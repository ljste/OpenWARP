using System;
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace OpenWarp {
    internal sealed class SignIn : Form {
        readonly NetworkInterface wifi;
        readonly WebView2 view = new WebView2();
        readonly string profile = Path.Combine(Path.GetTempPath(), "OpenWARP-WiFi-" + Guid.NewGuid().ToString("N"));
        readonly Timer lifetime = new Timer { Interval = 600000 };
        Process relay;
        readonly string loginUrl;

        internal SignIn(NetworkInterface wifi, string loginUrl) {
            this.wifi = wifi;
            this.loginUrl = loginUrl;
            Text = "OpenWARP | Wi-Fi sign-in"; Width = 880; Height = 660;
            view.Dock = DockStyle.Fill; Controls.Add(view);
            lifetime.Tick += delegate { Close(); }; lifetime.Start();
            Shown += async delegate {
                try { await Open(); } catch (Exception e) { if (!IsDisposed) { Tray.ShowError(e); Close(); } }
            };
        }

        async Task Open() {
            relay = Tray.Relay(wifi, "window");
            string line = await relay.StandardOutput.ReadLineAsync();
            if (IsDisposed) return;
            if (String.IsNullOrEmpty(line)) throw new IOException("The Wi-Fi sign-in relay could not start.");
            var config = line.Split(' ');
            var proxy = new Uri("http://127.0.0.1:" + int.Parse(config[0]));
            var options = new CoreWebView2EnvironmentOptions("--proxy-server=" + proxy.Authority + " --proxy-bypass-list=<-loopback> --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp");
            var environment = await CoreWebView2Environment.CreateAsync(null, profile, options);
            if (IsDisposed) return;
            var settings = environment.CreateCoreWebView2ControllerOptions();
            settings.IsInPrivateModeEnabled = true;
            await view.EnsureCoreWebView2Async(environment, settings);
            if (IsDisposed) return;
            var browser = view.CoreWebView2;
            browser.Settings.AreDevToolsEnabled = false;
            browser.Settings.IsWebMessageEnabled = false;
            browser.Settings.AreHostObjectsAllowed = false;
            browser.BasicAuthenticationRequested += (sender, e) => {
                Uri challenge;
                if (Uri.TryCreate(e.Uri, UriKind.Absolute, out challenge) && challenge.Host == proxy.Host && challenge.Port == proxy.Port) {
                    e.Response.UserName = "openwarp"; e.Response.Password = config[1];
                }
            };
            browser.NewWindowRequested += (sender, e) => { e.Handled = true; if (WebUrl(e.Uri)) browser.Navigate(e.Uri); };
            browser.NavigationStarting += (sender, e) => { e.Cancel = !WebUrl(e.Uri); };
            browser.LaunchingExternalUriScheme += (sender, e) => { e.Cancel = true; };
            browser.DownloadStarting += (sender, e) => { e.Cancel = true; };
            browser.PermissionRequested += (sender, e) => { e.State = CoreWebView2PermissionState.Deny; };
            browser.Navigate(WebUrl(loginUrl) ? loginUrl : "http://www.msftconnecttest.com/connecttest.txt");
        }

        static bool WebUrl(string value) {
            Uri url;
            return Uri.TryCreate(value, UriKind.Absolute, out url) && (url.Scheme == "http" || url.Scheme == "https");
        }

        protected override void OnFormClosed(FormClosedEventArgs e) {
            lifetime.Dispose(); view.Dispose();
            if (relay != null) { relay.StandardInput.Close(); relay.Dispose(); }
            Task.Run(async delegate {
                for (int i = 0; i < 20; i++) {
                    try { if (Directory.Exists(profile)) Directory.Delete(profile, true); return; }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                    await Task.Delay(500);
                }
            });
            base.OnFormClosed(e);
        }
    }
}
