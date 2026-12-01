using System;
using System.Security.Cryptography;
using System.Text;
using IdleMasterExtended.Properties;

namespace IdleMasterExtended
{
    /// <summary>
    /// Encrypts the Steam login cookies kept in user.config with Windows DPAPI (current user scope),
    /// so the file only contains ciphertext that can't be used on another machine or Windows account.
    /// Stored values look like "dpapi:&lt;base64&gt;". Values without the prefix are legacy plain text.
    /// </summary>
    internal static class SecretStore
    {
        private const string Prefix = "dpapi:";
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("IdleMasterExtended.SteamAuth.v1");

        // Settings that hold Steam login cookies
        private static readonly string[] SecretSettingNames =
        {
            "sessionid", "steamLogin", "steamLoginSecure", "steamMachineAuth",
            "steamparental", "steamRememberLogin", "steamRefreshToken"
        };

        public static string Protect(string value)
        {
            if (string.IsNullOrEmpty(value))
                return string.Empty;
            if (value.StartsWith(Prefix, StringComparison.Ordinal))
                return value;   // already encrypted (e.g. copied from another install)

            try
            {
                var cipher = ProtectedData.Protect(Encoding.UTF8.GetBytes(value), Entropy, DataProtectionScope.CurrentUser);
                return Prefix + Convert.ToBase64String(cipher);
            }
            catch (Exception ex)
            {
                // Never fall back to storing the secret in plain text
                Logger.Exception(ex, "SecretStore -> Protect failed");
                return string.Empty;
            }
        }

        public static string Unprotect(string stored)
        {
            if (string.IsNullOrEmpty(stored))
                return string.Empty;
            if (!stored.StartsWith(Prefix, StringComparison.Ordinal))
                return stored;  // legacy plain text; re-encrypted by ProtectExistingSettings

            try
            {
                var plain = ProtectedData.Unprotect(Convert.FromBase64String(stored.Substring(Prefix.Length)), Entropy, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(plain);
            }
            catch (Exception ex)
            {
                // Different Windows user/machine or corrupted value: treat as not signed in
                Logger.Exception(ex, "SecretStore -> Unprotect failed");
                return string.Empty;
            }
        }

        /// <summary>
        /// Encrypts any login values still stored in plain text (from older versions) and saves.
        /// </summary>
        public static void ProtectExistingSettings()
        {
            var settings = Settings.Default;
            var changed = false;

            foreach (var name in SecretSettingNames)
            {
                var raw = settings[name] as string;
                if (!string.IsNullOrEmpty(raw) && !raw.StartsWith(Prefix, StringComparison.Ordinal))
                {
                    settings[name] = Protect(raw);
                    changed = true;
                }
            }

            if (changed)
                settings.Save();
        }
    }
}
