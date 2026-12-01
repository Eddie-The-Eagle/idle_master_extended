using System;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using HtmlAgilityPack;
using IdleMasterExtended.Properties;

namespace IdleMasterExtended
{
    public class CookieClient : WebClient
    {
        internal CookieContainer Cookie = new CookieContainer();

        internal Uri ResponseUri;

        /// <summary>
        /// Instantiates a new <c>CookieClient</c> object.
        /// </summary>
        public CookieClient()
        {
            Cookie = GenerateCookies();
            Encoding = Encoding.UTF8;
        }

        /// <summary>
        /// Method <c>GetHttpAsync</c> will asynchronosly use a HTTP GET request (via <c>WebClient</c>) to the provided parameter <c>url</c>
        /// </summary>
        /// <param name="url">URL to send a GET request to</param>
        /// <param name="count">Number of retries to send a GET request</param>
        /// <returns>The HTML content of the HTTP GET response</returns>
        public static async Task<string> GetHttpAsync(string url, int count = 3)
        {
            while (true)
            {
                var client = new CookieClient();
                var content = string.Empty;

                try
                {
                    content = await client.DownloadStringTaskAsync(url);
                }
                catch (Exception ex)
                {
                    Logger.Exception(ex, "CookieClient -> GetHttpAsync, for url = " + url);
                }

                if (!string.IsNullOrWhiteSpace(content) || count == 0)
                    return content;

                count--;
            }
        }

        /// <summary>
        /// Method <c>IsLogined</c> will attempt to find out if the user has successfully logged in or not.
        /// </summary>
        /// <returns><c>true</c> if there was information available that confirms the login as successful, otherwise <c>false</c></returns>
        public static async Task<bool> IsLogined()
        {
            var document = new HtmlDocument();
            bool pageLoaded = false;

            try
            {
                var response = await GetHttpAsync(Settings.Default.myProfileURL);
                if (!string.IsNullOrEmpty(response))
                {
                    document.LoadHtml(response);
                    pageLoaded = true;
                }
            }
            catch (Exception ex)
            {
                Logger.Exception(ex, "CookieClient -> IsLogined, for url = " + Settings.Default.myProfileURL);
            }

            // No page at all (network problem etc.): not confirmed, but don't throw away the saved login
            if (!pageLoaded)
                return false;

            // The 'notification_count' contains the Steam profile notifications count. Every logged in user should have it available.
            var notificationCountNode = document.DocumentNode.SelectSingleNode("//span[@class='notification_count']");

            if (notificationCountNode is null || string.IsNullOrEmpty(notificationCountNode.InnerHtml))
            {
                // The user has no notification count available --> not logged in properly.
                ClearCookies();
                return false;
            }
            else
            {
                return true;
            }
        }

        private const string BrowserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

        /// <summary>
        /// Renews steamLoginSecure (valid ~24h) using the long-lived steamRefresh_steam cookie from
        /// login.steampowered.com, the same way the browser does: GET /jwt/refresh and follow the
        /// redirects (via steamcommunity.com/login/settoken), which set a new steamLoginSecure.
        /// </summary>
        /// <returns><c>true</c> if a new steamLoginSecure was obtained and saved</returns>
        public static async Task<bool> RefreshLoginToken()
        {
            var refreshToken = Settings.Default.steamRefreshToken;
            if (string.IsNullOrWhiteSpace(refreshToken))
                return false;

            // Network work on a background thread; settings are updated back on the calling (UI) thread
            var result = await Task.Run(() => RequestNewLogin(refreshToken));
            if (result == null || result.LoginSecure == null)
                return false;

            Settings.Default.steamLoginSecure = result.LoginSecure;
            if (result.SessionId != null)
                Settings.Default.sessionid = result.SessionId;
            if (string.IsNullOrWhiteSpace(Settings.Default.sessionid))
                Settings.Default.sessionid = Guid.NewGuid().ToString("N").Substring(0, 24);   // sessionid is just a random CSRF token
            if (result.RefreshToken != null)
                Settings.Default.steamRefreshToken = result.RefreshToken;                      // Steam may rotate the refresh cookie
            Settings.Default.myProfileURL = SteamProfile.GetSteamUrl();
            Settings.Default.Save();
            return true;
        }

        /// <summary>
        /// Makes sure steamLoginSecure is present and not about to expire, renewing it when a refresh cookie is available.
        /// </summary>
        public static async Task EnsureFreshLogin()
        {
            if (string.IsNullOrWhiteSpace(Settings.Default.steamRefreshToken))
                return;

            var expiry = GetLoginExpiryUtc(Settings.Default.steamLoginSecure);
            if (expiry == null || expiry.Value < DateTime.UtcNow.AddMinutes(30))
                await RefreshLoginToken();
        }

        /// <summary>
        /// Reads the expiry ("exp") from the JWT inside a steamLoginSecure value ("steamid||jwt"); null if unreadable.
        /// </summary>
        internal static DateTime? GetLoginExpiryUtc(string loginSecure)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(loginSecure))
                    return null;

                var decoded = WebUtility.UrlDecode(loginSecure);
                var sep = decoded.IndexOf("||", StringComparison.Ordinal);
                var jwt = sep >= 0 ? decoded.Substring(sep + 2) : decoded;
                var parts = jwt.Split('.');
                if (parts.Length < 2)
                    return null;

                var payload = parts[1].Replace('-', '+').Replace('_', '/');
                while (payload.Length % 4 != 0)
                    payload += "=";
                var json = Encoding.UTF8.GetString(Convert.FromBase64String(payload));

                var match = System.Text.RegularExpressions.Regex.Match(json, "\"exp\"\\s*:\\s*(\\d+)");
                if (!match.Success)
                    return null;

                return new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(long.Parse(match.Groups[1].Value));
            }
            catch
            {
                return null;
            }
        }

        private class LoginRefreshResult
        {
            public string LoginSecure;
            public string SessionId;
            public string RefreshToken;
        }

        private static LoginRefreshResult RequestNewLogin(string refreshToken)
        {
            var result = new LoginRefreshResult();

            try
            {
                // The cookie is "<steamid>||<jwt>"; browsers store it URL-encoded ("%7C%7C")
                var cookieValue = Uri.EscapeDataString(Uri.UnescapeDataString(refreshToken.Trim()));

                var jar = new CookieContainer();
                jar.Add(new Cookie("steamRefresh_steam", cookieValue, "/", "login.steampowered.com") { Secure = true, HttpOnly = true });

                var url = "https://login.steampowered.com/jwt/refresh?redir=" + Uri.EscapeDataString("https://steamcommunity.com/");

                for (int hop = 0; hop < 8 && url != null; hop++)
                {
                    var request = (HttpWebRequest)WebRequest.Create(url);
                    request.Method = "GET";
                    request.AllowAutoRedirect = false;
                    request.CookieContainer = jar;
                    request.UserAgent = BrowserUserAgent;
                    request.Accept = "text/html,application/xhtml+xml,*/*";
                    request.Referer = "https://steamcommunity.com/";

                    HttpWebResponse response;
                    try
                    {
                        response = (HttpWebResponse)request.GetResponse();
                    }
                    catch (WebException wex) when (wex.Response != null)
                    {
                        response = (HttpWebResponse)wex.Response;
                    }

                    using (response)
                    {
                        var setCookies = response.Headers.GetValues("Set-Cookie") ?? new string[0];
                        foreach (var setCookie in setCookies)
                        {
                            var loginSecure = GetCookieValue(setCookie, "steamLoginSecure");
                            if (loginSecure != null && loginSecure != "deleted" && WebUtility.UrlDecode(loginSecure).Contains("||"))
                                result.LoginSecure = loginSecure;

                            var refresh = GetCookieValue(setCookie, "steamRefresh_steam");
                            if (refresh != null && refresh != "deleted" && WebUtility.UrlDecode(refresh).Contains("||"))
                                result.RefreshToken = refresh;

                            var sessionId = GetCookieValue(setCookie, "sessionid");
                            if (!string.IsNullOrEmpty(sessionId) && sessionId != "deleted")
                                result.SessionId = sessionId;
                        }

                        var status = (int)response.StatusCode;
                        var location = response.Headers["Location"];
                        url = (status >= 300 && status < 400 && !string.IsNullOrEmpty(location))
                            ? new Uri(new Uri(url), location).AbsoluteUri
                            : null;
                    }

                    if (result.LoginSecure != null)
                        break;
                }

                // Fallback: cookies the jar picked up for steamcommunity.com
                if (result.LoginSecure == null)
                {
                    var c = jar.GetCookies(new Uri("https://steamcommunity.com/"))["steamLoginSecure"];
                    if (c != null && WebUtility.UrlDecode(c.Value).Contains("||"))
                        result.LoginSecure = c.Value;
                }
            }
            catch (Exception ex)
            {
                // Never log cookie values; the exception message is enough
                Logger.Exception(ex, "CookieClient -> RequestNewLogin");
            }

            return result;
        }

        // Extracts a cookie's value from one Set-Cookie header line (or a comma-joined set of them)
        private static string GetCookieValue(string setCookie, string name)
        {
            if (string.IsNullOrEmpty(setCookie))
                return null;

            var match = System.Text.RegularExpressions.Regex.Match(setCookie, "(?:^|[;,]\\s*)" + name + "=([^;,]*)");
            return match.Success ? match.Groups[1].Value : null;
        }

        protected override WebRequest GetWebRequest(Uri address)
        {
            var request = base.GetWebRequest(address);
            
            if (request is HttpWebRequest)
                (request as HttpWebRequest).CookieContainer = Cookie;
            
            return request;
        }

        protected override WebResponse GetWebResponse(WebRequest request, System.IAsyncResult result)
        {
            try
            {
                var baseResponse = base.GetWebResponse(request);

                var cookies = (baseResponse as HttpWebResponse).Cookies;

                // Check, if cookie should be deleted. This means that sessionID is now invalid and user has to log in again.
                // Maybe this shoud be done other way (authenticate exception), but because of shared settings and timers in frmMain...
                Cookie loginCookie = cookies["steamLoginSecure"];
                if (loginCookie != null && loginCookie.Value == "deleted")
                {
                    ClearCookies();
                }

                ResponseUri = baseResponse.ResponseUri;
                
                return baseResponse;
            }
            catch (Exception ex)
            {
                Logger.Exception(ex, "CookieClient -> WebResponse = " + request);
            }
            
            return null;
        }

        /// <summary>
        /// Settings (user.config) live in a folder derived from the exe's location, so a copy or build
        /// in a new place starts without the saved login. Copy the login from the most recently used
        /// other install's user.config instead.
        /// </summary>
        public static void ImportAuthFromOtherInstall()
        {
            try
            {
                var root = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IdleMasterExtended");
                if (!System.IO.Directory.Exists(root))
                    return;

                var files = new System.IO.DirectoryInfo(root).GetFiles("user.config", System.IO.SearchOption.AllDirectories);
                Array.Sort(files, (a, b) => b.LastWriteTimeUtc.CompareTo(a.LastWriteTimeUtc));

                foreach (var file in files)
                {
                    var values = new System.Collections.Generic.Dictionary<string, string>();
                    foreach (var setting in System.Xml.Linq.XDocument.Load(file.FullName).Descendants("setting"))
                    {
                        var name = (string)setting.Attribute("name");
                        var value = setting.Element("value");
                        if (name != null && value != null)
                            values[name] = value.Value;
                    }

                    string sessionId, loginSecure;
                    if (!values.TryGetValue("sessionid", out sessionId) || string.IsNullOrWhiteSpace(sessionId)
                        || !values.TryGetValue("steamLoginSecure", out loginSecure) || string.IsNullOrWhiteSpace(loginSecure))
                        continue;

                    string v;
                    Settings.Default.sessionid = sessionId;
                    Settings.Default.steamLoginSecure = loginSecure;
                    Settings.Default.steamLogin = values.TryGetValue("steamLogin", out v) ? v : string.Empty;
                    Settings.Default.steamparental = values.TryGetValue("steamparental", out v) ? v : string.Empty;
                    Settings.Default.steamMachineAuth = values.TryGetValue("steamMachineAuth", out v) ? v : string.Empty;
                    Settings.Default.steamRememberLogin = values.TryGetValue("steamRememberLogin", out v) ? v : string.Empty;
                    Settings.Default.myProfileURL = values.TryGetValue("myProfileURL", out v) ? v : string.Empty;
                    if (string.IsNullOrWhiteSpace(Settings.Default.steamRefreshToken) && values.TryGetValue("steamRefreshToken", out v))
                        Settings.Default.steamRefreshToken = v;
                    Settings.Default.Save();
                    return;
                }
            }
            catch (Exception ex)
            {
                Logger.Exception(ex, "CookieClient -> ImportAuthFromOtherInstall");
            }
        }

        private static void ClearCookies()
        {
            Settings.Default.sessionid = string.Empty;
            Settings.Default.steamLogin = string.Empty;
            Settings.Default.steamLoginSecure = string.Empty;
            Settings.Default.steamparental = string.Empty;
            Settings.Default.steamMachineAuth = string.Empty;
            Settings.Default.steamRememberLogin = string.Empty;
            Settings.Default.myProfileURL = string.Empty;

            Settings.Default.Save();
        }

        private static CookieContainer GenerateCookies()
        {
            var cookies = new CookieContainer();
            var target = new Uri("https://steamcommunity.com");

            cookies.Add(new Cookie("sessionid", Settings.Default.sessionid) { Domain = target.Host });
            cookies.Add(new Cookie("steamLoginSecure", Settings.Default.steamLoginSecure) { Domain = target.Host });
            cookies.Add(new Cookie("steamparental", Settings.Default.steamparental) { Domain = target.Host });
            cookies.Add(new Cookie("steamRememberLogin", Settings.Default.steamRememberLogin) { Domain = target.Host });
            cookies.Add(new Cookie(GetSteamMachineAuthCookieName(), Settings.Default.steamMachineAuth) { Domain = target.Host });

            return cookies;
        }

        private static string GetSteamMachineAuthCookieName()
        {
            if (Settings.Default.steamLoginSecure != null && Settings.Default.steamLoginSecure.Length > 17)
                return string.Format("steamMachineAuth{0}", Settings.Default.steamLoginSecure.Substring(0, 17));

            return "steamMachineAuth";
        }
    }
}
