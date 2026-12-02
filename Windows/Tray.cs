using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace OpenWarp {
    internal sealed class Tray : ApplicationContext {
        internal static readonly string DirectoryPath = AppDomain.CurrentDomain.BaseDirectory;
        const string LoginKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string Terms = "https://www.cloudflare.com/application/terms/";
        readonly NotifyIcon icon;
        readonly ToolStripMenuItem status, connect, disconnect, kill, login, tailscale, signin;
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        bool checking;
        int networkChanged;
        string previous = "", lastNetwork = "";
        DateTime nextCheck = DateTime.MinValue;
        SignIn window;

        static object Setting(string name, object fallback) {
            return Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\OpenWARP", name, fallback) ?? fallback;
        }

        static bool Flag(string name) { return Convert.ToInt32(Setting(name, 0)) != 0; }

        static bool AtLogin {
            get { return Registry.GetValue(@"HKEY_CURRENT_USER\" + LoginKey, "OpenWARP", null) != null; }
            set {
                using (var key = Registry.CurrentUser.CreateSubKey(LoginKey)) {
                    if (value) key.SetValue("OpenWARP", "\"" + Application.ExecutablePath + "\" --login");
                    else key.DeleteValue("OpenWARP", false);
                }
            }
        }

        static bool Consent() {
            if (Registry.GetValue(@"HKEY_CURRENT_USER\Software\OpenWARP", "Accepted", null) != null) return true;
            var result = MessageBox.Show("OpenWARP registers this device with Cloudflare. Review the Cloudflare application terms at " + Terms +
                "\n\nDo you agree and want to connect?", "Connect to Cloudflare WARP", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (result != DialogResult.Yes) return false;
            Registry.SetValue(@"HKEY_CURRENT_USER\Software\OpenWARP", "Accepted", 1);
            return true;
        }

        static void Command(int code) {
            using (var service = new ServiceController("OpenWARP")) service.ExecuteCommand(code);
        }

        ToolStripMenuItem Item(ContextMenuStrip menu, string name, Action action) {
            var item = new ToolStripMenuItem(name);
            item.Click += delegate { try { action(); RefreshMenu(); } catch (Exception e) { ShowError(e); } };
            menu.Items.Add(item);
            return item;
        }

        internal static void ShowError(Exception e) {
            MessageBox.Show(e.GetBaseException().Message, "OpenWARP", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        Tray(bool atLogin) {
            var menu = new ContextMenuStrip();
            status = new ToolStripMenuItem("Starting"); status.Enabled = false; menu.Items.Add(status);
            connect = Item(menu, "Connect", delegate { if (Consent()) Command(128); });
            disconnect = Item(menu, "Disconnect", delegate { Command(129); ClosePortal(); });
            menu.Items.Add(new ToolStripSeparator());
            login = Item(menu, "Connect at login", delegate { if (AtLogin || Consent()) AtLogin = !AtLogin; });
            kill = Item(menu, "Kill switch", delegate { Command(Flag("KillSwitch") ? 131 : 130); });
            tailscale = Item(menu, "Allow Tailscale peers", delegate { Command(Flag("AllowTailscale") ? 133 : 132); });
            signin = Item(menu, "Sign in to Wi-Fi...", delegate { OpenPortal(Wireless()); });
            menu.Items.Add(new ToolStripSeparator());
            Item(menu, "Quit and disconnect", delegate { Command(129); ExitThread(); });
            icon = new NotifyIcon { Icon = SystemIcons.Shield, Text = "OpenWARP", ContextMenuStrip = menu, Visible = true };
            icon.DoubleClick += delegate { MessageBox.Show(Convert.ToString(Setting("Status", "Disconnected")), "OpenWARP"); };
            menu.Opening += delegate { RefreshMenu(); };
            NetworkChange.NetworkAddressChanged += AddressChanged;
            timer.Interval = 3000; timer.Tick += async delegate { await Tick(); }; timer.Start();
            if (atLogin && AtLogin && Consent()) Command(128);
            RefreshMenu();
        }

        void RefreshMenu() {
            string state = Convert.ToString(Setting("Status", "Disconnected"));
            using (var service = new ServiceController("OpenWARP")) {
                if (service.Status != ServiceControllerStatus.Running) state = "Service stopped";
            }
            bool wanted = Flag("Requested");
            status.Text = state.Split(':')[0];
            status.ToolTipText = state;
            icon.Text = "OpenWARP: " + status.Text.Substring(0, Math.Min(45, status.Text.Length));
            kill.Checked = Flag("KillSwitch"); login.Checked = AtLogin;
            tailscale.Checked = Flag("AllowTailscale");
            connect.Enabled = !wanted; disconnect.Enabled = wanted;
            signin.Enabled = wanted && Wireless() != null;
        }

        static NetworkInterface Wireless() {
            return NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n =>
                n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && n.OperationalStatus == OperationalStatus.Up);
        }

        internal static Process Relay(NetworkInterface wifi, string mode) {
            var ip = wifi.GetIPProperties();
            var servers = String.Join(" ", ip.DnsAddresses.Select(a => a.ToString()));
            var info = new ProcessStartInfo(Path.Combine(DirectoryPath, "OpenWARP-Portal.exe"),
                "portal " + mode + " " + ip.GetIPv4Properties().Index + " " + servers);
            info.UseShellExecute = false; info.CreateNoWindow = true;
            info.RedirectStandardOutput = true; info.RedirectStandardInput = true;
            return Process.Start(info);
        }

        void AddressChanged(object sender, EventArgs e) { Interlocked.Exchange(ref networkChanged, 1); }

        async Task Tick() {
            if (checking) return;
            checking = true;
            try {
                RefreshMenu();
                var wifi = Wireless();
                if (!Flag("Requested") || wifi == null) { ClosePortal(); previous = ""; lastNetwork = ""; return; }
                string state = Convert.ToString(Setting("Status", ""));
                string network = wifi.Id + String.Join(",", wifi.GetIPProperties().GatewayAddresses.Select(g => g.Address.ToString()));
                bool changed = Interlocked.Exchange(ref networkChanged, 0) != 0 || network != lastNetwork;
                bool dropped = previous == "Connected" && state != previous;
                lastNetwork = network; previous = state;
                if (!changed && !dropped && DateTime.UtcNow < nextCheck) return;
                if (changed) { ClosePortal(); loginUrl = null; dismissedUntil = DateTime.MinValue; }
                nextCheck = DateTime.UtcNow.AddSeconds(window == null && state == "Connected" ? 90 : 10);
                string result = await Task.Run(delegate {
                    using (var process = Relay(wifi, "check")) {
                        if (!process.WaitForExit(10000)) { process.Kill(); return ""; }
                        return process.StandardOutput.ReadToEnd().Trim();
                    }
                });
                if (!Flag("Requested") || Wireless() == null || Wireless().Id != wifi.Id) return;
                if (result == "captive" || result.StartsWith("captive ", StringComparison.Ordinal)) {
                    loginUrl = result.Length > 8 ? result.Substring(8) : null;
                    if (window == null && DateTime.UtcNow >= dismissedUntil) OpenPortal(wifi);
                }
                if (result == "online" && window != null) ClosePortal();
            } catch (Exception e) { signin.ToolTipText = e.Message; }
            finally { checking = false; }
        }

        DateTime dismissedUntil;
        string loginUrl;
        void OpenPortal(NetworkInterface wifi) {
            if (wifi == null) return;
            if (window != null) { window.Activate(); return; }
            window = new SignIn(wifi, loginUrl);
            window.FormClosed += delegate { window = null; dismissedUntil = DateTime.UtcNow.AddMinutes(2); };
            window.Show();
        }
        void ClosePortal() { if (window != null) window.Close(); }

        protected override void ExitThreadCore() {
            NetworkChange.NetworkAddressChanged -= AddressChanged;
            timer.Stop(); timer.Dispose(); ClosePortal(); icon.Visible = false; icon.Dispose(); base.ExitThreadCore();
        }

        [STAThread]
        static void Main(string[] args) {
            bool first;
            using (var instance = new Mutex(true, @"Local\OpenWARP.Tray", out first)) {
                if (!first) return;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                try { Application.Run(new Tray(args.Contains("--login"))); } catch (Exception e) { ShowError(e); }
            }
        }
    }
}
