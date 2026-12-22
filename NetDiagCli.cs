using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace NetDiagCli
{
    internal static class Program
    {
        private const string AppVersion = "1.0.6";

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetConsoleProcessList(uint[] lpdwProcessList, uint dwProcessCount);

        private static bool IsLaunchedByDoubleClick()
        {
            if (Console.IsInputRedirected) return false;
            uint[] procIds = new uint[4];
            uint count = GetConsoleProcessList(procIds, (uint)procIds.Length);
            return count == 1;
        }

        private static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.Title = "NetDiagCli v" + AppVersion + " - ネットワーク遅延原因 徹底診断ツール";

            bool watchMode = args != null && args.Any(a => a.Equals("--watch", StringComparison.OrdinalIgnoreCase) || a.Equals("-w", StringComparison.OrdinalIgnoreCase));

            PrintBanner();

            try
            {
                if (watchMode) RunSpikeWatchMode(60);
                else RunFullDiagnostics();
            }
            catch (Exception ex)
            {
                WriteColorLine("[致命的エラー] 診断中に予期せぬ例外が発生しました: " + ex.Message, ConsoleColor.Red);
                return 1;
            }

            Console.WriteLine();
            WriteColorLine("診断完了。（60秒間の瞬間スパイク監視は netdiag -w で実行可能）", ConsoleColor.DarkGray);
            if (IsLaunchedByDoubleClick())
            {
                Console.WriteLine("Enterキーを押すと終了します...");
                Console.ReadLine();
            }
            return 0;
        }
        private static void PrintBanner()
        {
            WriteColorLine("========================================================================", ConsoleColor.Cyan);
            WriteColorLine("  NetDiagCli v" + AppVersion + " - ネットワーク遅延・ボトルネック徹底究明エンジン", ConsoleColor.White);
            WriteColorLine("  実行日時: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), ConsoleColor.Gray);
            WriteColorLine("========================================================================", ConsoleColor.Cyan);
        }

        private static void PrintSection(string title)
        {
            Console.WriteLine();
            WriteColorLine("■ " + title, ConsoleColor.Cyan);
            WriteColorLine("------------------------------------------------------------------------", ConsoleColor.DarkCyan);
        }

        private static void WriteColorLine(string text, ConsoleColor color)
        {
            ConsoleColor prev = Console.ForegroundColor;
            Console.ForegroundColor = color;
            Console.WriteLine(text);
            Console.ForegroundColor = prev;
        }

        private static void WriteFinding(string level, string message)
        {
            ConsoleColor color = ConsoleColor.Green;
            if (level == "重大") color = ConsoleColor.Red;
            else if (level == "警告") color = ConsoleColor.Yellow;
            else if (level == "情報") color = ConsoleColor.Gray;

            ConsoleColor prev = Console.ForegroundColor;
            Console.ForegroundColor = color;
            Console.Write("  [" + level + "] ");
            Console.ForegroundColor = ConsoleColor.White;
            Console.WriteLine(message);
            Console.ForegroundColor = prev;
        }

        private static void RunFullDiagnostics()
        {
            List<string> rootCauses = new List<string>();
            IPAddress gatewayIp = null;
            List<IPAddress> dnsServers = new List<IPAddress>();

            PrintSection("1. 物理ネットワークアダプタ・Wi-Fi電波強度 & TCPスタック診断");
            AnalyzeAdaptersAndTcpStack(rootCauses, out gatewayIp, out dnsServers);

            PrintSection("2. IPv4 vs IPv6 経路不整合・フォールバック遅延診断");
            AnalyzeIpv6Health(rootCauses);

            PrintSection("3. 区間別レイテンシ・パケットロス・ジッタ精密計測 (ICMP)");
            double baseExtRtt = AnalyzePingHops(rootCauses, gatewayIp);

            PrintSection("4. DNSキャッシュ回避・純粋応答スピード実測比較");
            AnalyzeDnsPerformance(rootCauses, dnsServers);

            PrintSection("5. 大容量ダウンロード持続速度・TLS証明書検証・プロキシ干渉診断");
            bool tlsIntercepted = false;
            double downloadMbps = AnalyzeSustainedThroughputAndTls(rootCauses, out tlsIntercepted);

            PrintSection("6. バッファブロート (通信負荷時の遅延跳ね上がり) 判定");
            AnalyzeBufferbloat(rootCauses, baseExtRtt, downloadMbps);

            PrintSection("7. セキュリティソフト・バックグラウンド干渉評価");
            AnalyzeSecuritySoftware(rootCauses, tlsIntercepted, downloadMbps);

            PrintSection("総合診断レポート（特定された遅延要因と対処指針）");
            if (rootCauses.Count == 0)
            {
                WriteFinding("正常", "OSネットワーク層・Wi-Fi電波品質・TCP自動チューニング・DNS・回線速度のすべてが正常です。");
            }
            else
            {
                for (int i = 0; i < rootCauses.Count; i++)
                {
                    WriteFinding("重大", (i + 1) + ". " + rootCauses[i]);
                }
            }
        }
        private static bool IsVirtualOrVpnAdapter(NetworkInterface nic)
        {
            string combined = (nic.Name + " " + nic.Description).ToLowerInvariant();
            string[] keywords = new string[]
            {
                "virtual", "vpn", "tap-", "tap ", "tun", "hyper-v", "vmware",
                "virtualbox", "wsl", "wireguard", "tailscale", "zerotier", "loopback", "pseudo"
            };
            for (int i = 0; i < keywords.Length; i++)
            {
                if (combined.Contains(keywords[i])) return true;
            }
            return false;
        }

        private static NetworkInterface SelectPrimaryPhysicalNic()
        {
            NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
            NetworkInterface bestNic = null;
            int bestMetric = int.MaxValue;

            for (int i = 0; i < nics.Length; i++)
            {
                NetworkInterface nic = nics[i];
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback || nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                if (IsVirtualOrVpnAdapter(nic)) continue;

                IPInterfaceProperties props = nic.GetIPProperties();
                bool hasIpv4Gw = false;
                for (int g = 0; g < props.GatewayAddresses.Count; g++)
                {
                    if (props.GatewayAddresses[g].Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        hasIpv4Gw = true;
                        break;
                    }
                }
                if (!hasIpv4Gw) continue;

                int metric = 9999;
                try
                {
                    IPv4InterfaceProperties v4 = props.GetIPv4Properties();
                    if (v4 != null) metric = v4.Index;
                }
                catch { }

                if (bestNic == null || metric < bestMetric)
                {
                    bestNic = nic;
                    bestMetric = metric;
                }
            }
            return bestNic;
        }

        private static void AnalyzeWifiSignalQuality(List<string> rootCauses)
        {
            string wlanOut = RunCommandOutput("netsh", "wlan show interfaces");
            if (string.IsNullOrEmpty(wlanOut)) return;

            Match sigMatch = Regex.Match(wlanOut, "(?:Signal|シグナル)\\s*:\\s*(\\d+)%", RegexOptions.IgnoreCase);
            Match radioMatch = Regex.Match(wlanOut, "(?:Radio type|無線の種類)\\s*:\\s*(.+)", RegexOptions.IgnoreCase);
            Match chanMatch = Regex.Match(wlanOut, "(?:Channel|チャネル)\\s*:\\s*(\\d+)", RegexOptions.IgnoreCase);
            Match bandMatch = Regex.Match(wlanOut, "(?:Band|バンド)\\s*:\\s*(.+)", RegexOptions.IgnoreCase);

            if (sigMatch.Success)
            {
                int signalPct = int.Parse(sigMatch.Groups[1].Value);
                string radio = radioMatch.Success ? radioMatch.Groups[1].Value.Trim() : "不明";
                int channel = chanMatch.Success ? int.Parse(chanMatch.Groups[1].Value) : 0;
                string band = bandMatch.Success ? bandMatch.Groups[1].Value.Trim() : (channel >= 36 ? "5 GHz" : (channel > 0 ? "2.4 GHz" : "不明"));

                Console.WriteLine(string.Format("  Wi-Fi詳細  : 規格 {0} / 帯域 {1} (Ch.{2}) / 電波強度 {3}%", radio, band, channel, signalPct));

                if (signalPct < 60)
                {
                    WriteFinding("警告", "Wi-Fiの電波強度が低下しています (" + signalPct + "%)。パケット再送や速度低下の原因になります。");
                    rootCauses.Add("Wi-Fi電波強度不足（" + signalPct + "%）。ルーターとの距離・遮蔽物・USBアダプタの設置位置（延長ケーブルで机上へ出す等）を改善してください。");
                }
                else if (channel > 0 && channel <= 14)
                {
                    WriteFinding("警告", "混雑しやすい 2.4GHz帯 (Ch." + channel + ") で接続されています。");
                    rootCauses.Add("Wi-Fi 2.4GHz帯接続による電波干渉（5GHz / 6GHz帯のSSIDへ接続変更を推奨）。");
                }
                else
                {
                    WriteFinding("正常", string.Format("Wi-Fi電波強度・周波数帯は良好です ({0}% / {1})。", signalPct, band));
                }
            }
        }
        private static void AnalyzeAdaptersAndTcpStack(List<string> rootCauses, out IPAddress gatewayIp, out List<IPAddress> dnsServers)
        {
            gatewayIp = null;
            dnsServers = new List<IPAddress>();

            NetworkInterface primaryNic = SelectPrimaryPhysicalNic();
            if (primaryNic != null)
            {
                IPInterfaceProperties props = primaryNic.GetIPProperties();
                double speedMbps = primaryNic.Speed / 1000000.0;
                Console.WriteLine("  選択物理NIC: " + primaryNic.Name + " (" + primaryNic.Description + ")");
                Console.WriteLine("  リンク速度 : " + speedMbps.ToString("F0") + " Mbps");

                if (primaryNic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
                {
                    AnalyzeWifiSignalQuality(rootCauses);
                }

                for (int g = 0; g < props.GatewayAddresses.Count; g++)
                {
                    IPAddress gw = props.GatewayAddresses[g].Address;
                    if (gw.AddressFamily == AddressFamily.InterNetwork && gatewayIp == null) gatewayIp = gw;
                }
                for (int d = 0; d < props.DnsAddresses.Count; d++)
                {
                    IPAddress dns = props.DnsAddresses[d];
                    if (dns.AddressFamily == AddressFamily.InterNetwork && !dnsServers.Contains(dns)) dnsServers.Add(dns);
                }
                Console.WriteLine("  ゲートウェイ: " + (gatewayIp != null ? gatewayIp.ToString() : "未検出") +
                                  " / 設定DNS: " + (dnsServers.Count > 0 ? string.Join(", ", dnsServers.Select(x => x.ToString()).ToArray()) : "未検出"));
            }
            else
            {
                WriteFinding("重大", "有効な物理インターネットアダプタが見つかりません。");
                rootCauses.Add("物理ネットワークアダプタがオフラインです。");
            }

            string netshTcp = RunCommandOutput("netsh", "int tcp show global");
            if (!string.IsNullOrEmpty(netshTcp))
            {
                bool autoTuningDisabled = Regex.IsMatch(
                    netshTcp,
                    "(Receive Window Auto-Tuning Level|受信ウィンドウ自動チューニング レベル)\\s*:\\s*disabled",
                    RegexOptions.IgnoreCase);

                if (autoTuningDisabled)
                {
                    WriteFinding("重大", "Windowsの「TCP受信ウィンドウ自動チューニング」が無効化(disabled)されています！");
                    rootCauses.Add("TCP受信ウィンドウ自動チューニング無効（管理者PowerShellで 'netsh int tcp set global autotuninglevel=normal' を実行してください）。");
                }
                else
                {
                    WriteFinding("正常", "Windows TCP受信ウィンドウ自動チューニングは有効です。");
                }
            }

            IWebProxy sysProxy = WebRequest.GetSystemWebProxy();
            Uri testUri = new Uri("https" + "://" + "www." + "google" + ".com");
            Uri proxyUri = sysProxy != null ? sysProxy.GetProxy(testUri) : null;
            if (proxyUri != null && proxyUri.Host != testUri.Host)
            {
                WriteFinding("警告", "システムプロキシが設定されています: " + proxyUri);
                rootCauses.Add("システムプロキシ経由の通信（" + proxyUri + "）。");
            }
            else
            {
                WriteFinding("正常", "システムプロキシの干渉はありません（直接接続）。");
            }
        }

        private static void AnalyzeIpv6Health(List<string> rootCauses)
        {
            bool hasGlobalIpv6 = false;
            NetworkInterface primaryNic = SelectPrimaryPhysicalNic();
            if (primaryNic != null)
            {
                foreach (UnicastIPAddressInformation ua in primaryNic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6 && !ua.Address.IsIPv6LinkLocal && !IPAddress.IsLoopback(ua.Address))
                    {
                        hasGlobalIpv6 = true;
                    }
                }
            }

            Console.WriteLine("  グローバルIPv6アドレス割り当て: " + (hasGlobalIpv6 ? "あり" : "なし (IPv4のみ)"));

            if (hasGlobalIpv6)
            {
                Stopwatch sw = Stopwatch.StartNew();
                bool ipv6Ok = false;
                try
                {
                    using (TcpClient c6 = new TcpClient(AddressFamily.InterNetworkV6))
                    {
                        IAsyncResult ar = c6.BeginConnect(IPAddress.Parse("2606:4700:4700::1111"), 443, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(1500))
                        {
                            c6.EndConnect(ar);
                            ipv6Ok = true;
                        }
                    }
                }
                catch { ipv6Ok = false; }
                sw.Stop();

                if (!ipv6Ok)
                {
                    WriteFinding("重大", "IPv6アドレスが割り当てられているのに、外部IPv6通信が遮断/タイムアウトしています！");
                    rootCauses.Add("IPv6経路不完全（偽IPv6状態）：アダプタプロパティでIPv6を無効化すると改善します。");
                }
                else
                {
                    WriteFinding("正常", string.Format("IPv6外部接続は正常に疎通しています ({0:F1} ms)。", sw.Elapsed.TotalMilliseconds));
                }
            }
            else
            {
                WriteFinding("正常", "IPv4シングルスタック構成のため、IPv6フォールバック遅延は発生しません。");
            }
        }

        private static string RunCommandOutput(string fileName, string arguments)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(fileName, arguments);
                psi.RedirectStandardOutput = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                using (Process p = Process.Start(psi))
                {
                    string outStr = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(2000);
                    return outStr;
                }
            }
            catch { return ""; }
        }
        private static double AnalyzePingHops(List<string> rootCauses, IPAddress gatewayIp)
        {
            if (gatewayIp != null)
            {
                MeasurePingTarget("デフォルトゲートウェイ (物理ルーター)", gatewayIp, 10, rootCauses, 15.0, 2.0);
            }
            return MeasurePingTarget("Cloudflare (1.1.1.1 / 外部回線)", IPAddress.Parse("1.1.1.1"), 12, rootCauses, 45.0, 2.0);
        }

        private static double MeasurePingTarget(string label, IPAddress target, int count, List<string> rootCauses, double warnAvgMs, double warnLossPct)
        {
            List<double> rtts = new List<double>();
            int lost = 0;
            byte[] buffer = new byte[32];

            using (Ping ping = new Ping())
            {
                for (int i = 0; i < count; i++)
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    try
                    {
                        PingReply reply = ping.Send(target, 1500, buffer);
                        sw.Stop();
                        if (reply != null && reply.Status == IPStatus.Success) rtts.Add(sw.Elapsed.TotalMilliseconds);
                        else lost++;
                    }
                    catch { lost++; }
                    Thread.Sleep(30);
                }
            }

            double lossPct = (lost * 100.0) / count;
            if (rtts.Count == 0)
            {
                WriteFinding("重大", label + " [" + target + "] -> 全パケット損失");
                rootCauses.Add(label + " への応答が遮断されています。");
                return -1.0;
            }

            double avg = rtts.Average();
            double max = rtts.Max();
            string summary = string.Format("{0} [{1}] -> 平均: {2:F1}ms / 最大: {3:F1}ms / ロス: {4:F1}%", label, target, avg, max, lossPct);

            if (lossPct > warnLossPct || avg > warnAvgMs)
            {
                WriteFinding("警告", summary);
                rootCauses.Add(label + " の遅延・パケットロス（平均 " + avg.ToString("F1") + "ms）。");
            }
            else
            {
                WriteFinding("正常", summary);
            }
            return avg;
        }

        private static void AnalyzeDnsPerformance(List<string> rootCauses, List<IPAddress> dnsServers)
        {
            string uncachedDomain1 = "probe-" + Guid.NewGuid().ToString("N").Substring(0, 12) + ".example" + ".com";
            string uncachedDomain2 = "probe-" + Guid.NewGuid().ToString("N").Substring(0, 12) + ".example" + ".com";

            Stopwatch swSys = Stopwatch.StartNew();
            try
            {
                Dns.GetHostAddresses(uncachedDomain1);
            }
            catch (SocketException)
            {
            }
            swSys.Stop();
            double osUncachedMs = swSys.Elapsed.TotalMilliseconds;

            double primaryDnsMs = (dnsServers.Count > 0) ? MeasureRawUdpDns(dnsServers[0], uncachedDomain2) : -1.0;
            double cfDnsMs = MeasureRawUdpDns(IPAddress.Parse("1.1.1.1"), uncachedDomain2);

            Console.WriteLine(string.Format("  OS DNS非キャッシュ応答   : {0:F1} ms (NXDOMAIN実測)", osUncachedMs));
            if (primaryDnsMs >= 0) Console.WriteLine(string.Format("  設定DNS ({0}) 直接応答 : {1:F1} ms", dnsServers[0], primaryDnsMs));
            if (cfDnsMs >= 0) Console.WriteLine(string.Format("  Cloudflare (1.1.1.1) 応答: {0:F1} ms", cfDnsMs));

            if (osUncachedMs > 120.0 || (primaryDnsMs > 80.0 && cfDnsMs > 0 && primaryDnsMs > cfDnsMs * 2.5))
            {
                WriteFinding("警告", "非キャッシュDNS名前解決が遅延しています（" + osUncachedMs.ToString("F1") + " ms）。");
                rootCauses.Add("DNS応答遅延（非キャッシュ " + osUncachedMs.ToString("F0") + "ms）。DNSサーバーを 1.1.1.1 / 8.8.8.8 へ固定することを推奨します。");
            }
            else
            {
                WriteFinding("正常", "DNS名前解決（キャッシュ回避実測）は高速に機能しています。");
            }
        }

        private static double MeasureRawUdpDns(IPAddress dnsServer, string domain)
        {
            byte[] query = BuildDnsQueryPacket(domain);
            using (UdpClient udp = new UdpClient())
            {
                udp.Client.ReceiveTimeout = 1500;
                Stopwatch sw = Stopwatch.StartNew();
                try
                {
                    udp.Send(query, query.Length, new IPEndPoint(dnsServer, 53));
                    IPEndPoint remote = null;
                    byte[] resp = udp.Receive(ref remote);
                    sw.Stop();
                    if (resp != null && resp.Length > 12) return sw.Elapsed.TotalMilliseconds;
                }
                catch { return -1.0; }
            }
            return -1.0;
        }

        private static byte[] BuildDnsQueryPacket(string domain)
        {
            List<byte> pkt = new List<byte>();
            pkt.AddRange(new byte[] { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
            string[] labels = domain.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                byte[] bytes = Encoding.ASCII.GetBytes(labels[i]);
                pkt.Add((byte)bytes.Length);
                pkt.AddRange(bytes);
            }
            pkt.Add(0x00);
            pkt.AddRange(new byte[] { 0x00, 0x01, 0x00, 0x01 });
            return pkt.ToArray();
        }
        private static double AnalyzeSustainedThroughputAndTls(List<string> rootCauses, out bool tlsIntercepted)
        {
            tlsIntercepted = false;
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13;
            string tlsHost = "www." + "google" + ".com";
            SslPolicyErrors capturedPolicyErrors = SslPolicyErrors.None;

            try
            {
                Stopwatch sw = Stopwatch.StartNew();
                using (TcpClient client = new TcpClient())
                {
                    client.Connect(tlsHost, 443);
                    double tcpMs = sw.Elapsed.TotalMilliseconds;

                    sw.Restart();
                    using (SslStream ssl = new SslStream(client.GetStream(), false, (sender, cert, chain, errors) =>
                    {
                        capturedPolicyErrors = errors;
                        return errors == SslPolicyErrors.None;
                    }))
                    {
                        ssl.AuthenticateAsClient(tlsHost, null, SslProtocols.Tls12 | SslProtocols.Tls13, false);
                        double tlsMs = sw.Elapsed.TotalMilliseconds;
                        string issuer = ssl.RemoteCertificate != null ? ssl.RemoteCertificate.Issuer : "Unknown";

                        Console.WriteLine(string.Format("  TCP接続: {0:F1} ms / TLS確立: {1:F1} ms / 証明書検証: {2}", tcpMs, tlsMs, capturedPolicyErrors));
                        Console.WriteLine("  TLS証明書発行元: " + issuer);

                        if (issuer.IndexOf("Norton", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            issuer.IndexOf("Symantec", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            issuer.IndexOf("Kaspersky", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            issuer.IndexOf("ESET", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            issuer.IndexOf("Avast", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            tlsIntercepted = true;
                            WriteFinding("警告", "セキュリティソフトがSSL/HTTPS通信を復号・中間検査しています (" + issuer + ")。");
                            rootCauses.Add("セキュリティソフトによるHTTPS復号スキャン介入（証明書発行元: " + issuer + "）。");
                        }
                    }
                }
            }
            catch (AuthenticationException aex)
            {
                tlsIntercepted = true;
                WriteFinding("重大", "TLS証明書検証エラー (" + capturedPolicyErrors + "): " + aex.Message);
                rootCauses.Add("TLS証明書検証失敗（中間プロキシまたはセキュリティソフトのルート証明書干渉: " + capturedPolicyErrors + "）。");
            }
            catch (Exception ex)
            {
                WriteFinding("警告", "TLS直接検証時に例外発生 (" + ex.Message + ")。");
            }

            string probeUrl = "https" + "://" + "speed." + "cloudflare" + ".com/__down?bytes=10000000";
            Stopwatch swTotal = Stopwatch.StartNew();
            double ttfbMs = 0.0;
            long totalBytes = 0;

            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(probeUrl);
                req.Method = "GET";
                req.Timeout = 15000;
                req.ReadWriteTimeout = 15000;

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    ttfbMs = swTotal.Elapsed.TotalMilliseconds;
                    using (Stream stream = resp.GetResponseStream())
                    {
                        byte[] buf = new byte[65536];
                        int read;
                        while ((read = stream.Read(buf, 0, buf.Length)) > 0) totalBytes += read;
                    }
                }
                swTotal.Stop();

                double downloadSec = (swTotal.Elapsed.TotalMilliseconds - ttfbMs) / 1000.0;
                if (downloadSec <= 0.001) downloadSec = 0.001;
                double mbps = (totalBytes * 8.0) / (downloadSec * 1000000.0);

                Console.WriteLine(string.Format("  10MB連続ダウンロード: TTFB {0:F1} ms / 実効持続速度 {1:F2} Mbps ({2:F2} MB/s)", ttfbMs, mbps, mbps / 8.0));

                if (mbps < 25.0)
                {
                    WriteFinding("警告", "10MB連続ダウンロード速度が " + mbps.ToString("F1") + " Mbps と低速です。");
                    rootCauses.Add("持続ダウンロードスループット低下（" + mbps.ToString("F1") + " Mbps）。");
                }
                else
                {
                    WriteFinding("正常", "10MB持続ダウンロード速度は高速です (" + mbps.ToString("F1") + " Mbps)。");
                }
                return mbps;
            }
            catch (Exception ex)
            {
                WriteFinding("重大", "10MBダウンロード計測に失敗しました: " + ex.Message);
                rootCauses.Add("大容量HTTPSダウンロードの失敗・タイムアウト。");
                return -1.0;
            }
        }
        private static void AnalyzeBufferbloat(List<string> rootCauses, double baseExtRtt, double downloadMbps)
        {
            if (baseExtRtt <= 0 || downloadMbps <= 0) return;

            CancellationTokenSource cts = new CancellationTokenSource();
            string bloatUrl = "https" + "://" + "speed." + "cloudflare" + ".com/__down?bytes=5000000";

            Task loadTask = Task.Run(() =>
            {
                byte[] buf = new byte[32768];
                while (!cts.Token.IsCancellationRequested)
                {
                    HttpWebRequest req = null;
                    try
                    {
                        req = (HttpWebRequest)WebRequest.Create(bloatUrl);
                        req.Method = "GET";
                        req.Timeout = 5000;
                        req.ReadWriteTimeout = 5000;

                        using (CancellationTokenRegistration reg = cts.Token.Register(() =>
                        {
                            try { if (req != null) req.Abort(); } catch { }
                        }))
                        using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                        using (Stream stream = resp.GetResponseStream())
                        {
                            while (!cts.Token.IsCancellationRequested && stream.Read(buf, 0, buf.Length) > 0)
                            {
                            }
                        }
                    }
                    catch
                    {
                        if (cts.Token.IsCancellationRequested) break;
                    }
                }
            }, cts.Token);

            Thread.Sleep(300);
            List<double> loadedRtts = new List<double>();
            using (Ping ping = new Ping())
            {
                for (int i = 0; i < 8; i++)
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    try
                    {
                        PingReply rep = ping.Send(IPAddress.Parse("1.1.1.1"), 1500);
                        sw.Stop();
                        if (rep != null && rep.Status == IPStatus.Success) loadedRtts.Add(sw.Elapsed.TotalMilliseconds);
                    }
                    catch { }
                    Thread.Sleep(80);
                }
            }

            cts.Cancel();
            try { loadTask.Wait(1500); } catch { }
            cts.Dispose();

            if (loadedRtts.Count > 0)
            {
                double loadedAvg = loadedRtts.Average();
                double bloatDelta = loadedAvg - baseExtRtt;
                Console.WriteLine(string.Format("  無負荷時RTT: {0:F1} ms -> 5MB負荷時RTT: {1:F1} ms (遅延増加: +{2:F1} ms)", baseExtRtt, loadedAvg, bloatDelta));

                if (bloatDelta > 80.0)
                {
                    WriteFinding("警告", "通信負荷時の遅延跳ね上がり（バッファブロート）を検出 (+" + bloatDelta.ToString("F0") + "ms)。");
                    rootCauses.Add("バッファブロート発生（負荷時 +" + bloatDelta.ToString("F0") + "ms）。");
                }
                else
                {
                    WriteFinding("正常", "負荷時の遅延増加は許容範囲内です (+" + bloatDelta.ToString("F1") + "ms)。");
                }
            }
        }

        private static void AnalyzeSecuritySoftware(List<string> rootCauses, bool tlsIntercepted, double downloadMbps)
        {
            string[] securityProcs = new string[] { "NortonSvc", "nsWscSvc", "avp", "ekrn", "McAfee" };
            Process[] allProcs = Process.GetProcesses();
            List<string> foundSecurity = new List<string>();

            for (int i = 0; i < allProcs.Length; i++)
            {
                try
                {
                    string name = allProcs[i].ProcessName;
                    for (int s = 0; s < securityProcs.Length; s++)
                    {
                        if (name.Equals(securityProcs[s], StringComparison.OrdinalIgnoreCase) && !foundSecurity.Contains(name))
                        {
                            foundSecurity.Add(name);
                        }
                    }
                }
                catch { }
                finally { allProcs[i].Dispose(); }
            }

            if (foundSecurity.Contains("NortonSvc") || foundSecurity.Contains("nsWscSvc"))
            {
                bool hasNegativeImpact = tlsIntercepted || (downloadMbps > 0 && downloadMbps < 40.0);
                if (hasNegativeImpact)
                {
                    WriteFinding("警告", "Nortonが稼働中であり、TLS介入または速度低下の兆候が見られます。");
                    rootCauses.Add("Nortonのネットワーク保護（HTTPSスキャン / IPS）が通信速度・TLS処理に干渉している可能性があります。");
                }
                else
                {
                    WriteFinding("情報", "Nortonが稼働中ですが、現在の通信速度・TLS検証への悪影響は確認されていません。");
                }
            }
            else
            {
                WriteFinding("正常", "外部セキュリティソフトによる通信干渉は検出されませんでした。");
            }
        }

        private static void RunSpikeWatchMode(int durationSec)
        {
            PrintSection("瞬間的遅延スパイク連続監視モード (" + durationSec + "秒間)");
            using (Ping ping = new Ping())
            {
                for (int sec = 1; sec <= durationSec; sec++)
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    PingReply r = ping.Send(IPAddress.Parse("1.1.1.1"), 1000);
                    sw.Stop();
                    if (r == null || r.Status != IPStatus.Success)
                        WriteColorLine(string.Format("  [{0}] #{1:D2} [パケット損失!]", DateTime.Now.ToString("HH:mm:ss"), sec), ConsoleColor.Red);
                    else if (sw.Elapsed.TotalMilliseconds > 50.0)
                        WriteColorLine(string.Format("  [{0}] #{1:D2} [遅延スパイク] {2:F1}ms", DateTime.Now.ToString("HH:mm:ss"), sec, sw.Elapsed.TotalMilliseconds), ConsoleColor.Yellow);
                    else if (sec % 10 == 0)
                        Console.WriteLine(string.Format("  [{0}] #{1:D2} 正常 ({2:F1}ms)", DateTime.Now.ToString("HH:mm:ss"), sec, sw.Elapsed.TotalMilliseconds));
                    Thread.Sleep(950);
                }
            }
        }
    }
}
