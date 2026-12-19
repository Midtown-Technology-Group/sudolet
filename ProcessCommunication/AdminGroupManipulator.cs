//
// Copyright © 2010-2025, Sinclair Community College
// Licensed under the GNU General Public License, version 3.
// See the LICENSE file in the project root for full license information.
//
// Fork modifications: Sudolet (2026).
//

namespace Sudolet
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Security.Principal;

    /// <summary>
    /// Implements the administrative-group operations on behalf of an already-authenticated user.
    /// </summary>
    public class AdminGroupManipulator
    {
        public ElevationStatus AddUserToAdministratorsGroup(UserIdentitySnapshot userIdentity, string reason, string remoteAddress = null)
        {
            if (userIdentity == null)
            {
                return ElevationStatus.Failed;
            }

            if (!IsReasonAcceptable(reason))
            {
                return ElevationStatus.ReasonRequired;
            }

            if (!string.IsNullOrEmpty(remoteAddress))
            {
                ApplicationLog.WriteEvent(
                    string.Format(Properties.Resources.RequestSentFromHost, remoteAddress),
                    EventID.RemoteRequestInformation,
                    EventLogEntryType.Information);
            }

            int timeoutMinutes = GetTimeoutForUser(userIdentity);
            DateTime expirationTime = DateTime.UtcNow.AddMinutes(timeoutMinutes);
            ElevationStatus status = LocalAdministratorGroup.AddUser(userIdentity, expirationTime, remoteAddress);
            if ((status == ElevationStatus.Granted) && !string.IsNullOrWhiteSpace(reason))
            {
                try
                {
                    ApplicationLog.WriteEvent(
                        string.Format("The user provided the following reason for administrator rights: {0}", SanitizeLogText(reason)),
                        EventID.ReasonProvidedByUser,
                        EventLogEntryType.Information);
                }
                catch (Exception)
                {
                }
            }

            return status;
        }

        private static string SanitizeLogText(string value)
        {
            System.Text.StringBuilder builder = new System.Text.StringBuilder(value.Length);
            foreach (char character in value.Trim())
            {
                bool unsafeCharacter = char.IsControl(character)
                    || (System.Globalization.CharUnicodeInfo.GetUnicodeCategory(character) == System.Globalization.UnicodeCategory.Format);
                builder.Append(unsafeCharacter ? ' ' : character);
            }

            return builder.ToString();
        }

        private static bool IsReasonAcceptable(string reason)
        {
            ReasonPrompt prompt = Settings.PromptForReason;
            if (prompt == ReasonPrompt.None)
            {
                return true;
            }

            string trimmed = (reason ?? string.Empty).Trim();
            if (trimmed.Length == 0)
            {
                return prompt != ReasonPrompt.Required;
            }

            int maximumLength = Settings.MaximumReasonLength;
            if (trimmed.Length > maximumLength)
            {
                return false;
            }

            if (Settings.AllowFreeTextReason)
            {
                return true;
            }

            string[] canned = Settings.CannedReasons;
            if (canned == null || canned.Length == 0)
            {
                return false;
            }

            foreach (string option in canned)
            {
                if (string.Equals((option ?? string.Empty).Trim(), trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        public bool RemoveUserFromAdministratorsGroup(UserIdentitySnapshot userIdentity, RemovalReason reason)
        {
            if (userIdentity == null)
            {
                return false;
            }

            lock (EncryptedSettings.SyncRoot)
            {
                if (!this.UserIsInList(userIdentity))
                {
                    return false;
                }

                return LocalAdministratorGroup.RemoveUser(userIdentity.UserSid, reason);
            }
        }

        public bool UserIsInList(UserIdentitySnapshot userIdentity)
        {
            if (userIdentity == null)
            {
                return false;
            }

            lock (EncryptedSettings.SyncRoot)
            {
                EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                return encryptedSettings.ContainsSID(userIdentity.UserSid);
            }
        }

        public bool UserSessionIsInList(int sessionID)
        {
            SecurityIdentifier sid = LsaLogonSessions.LogonSessions.GetSidForSessionId(sessionID);
            if (sid == null)
            {
                return false;
            }

            lock (EncryptedSettings.SyncRoot)
            {
                EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                return encryptedSettings.ContainsSID(sid);
            }
        }

        public bool UserIsAuthorizedLocally(UserIdentitySnapshot userIdentity)
        {
            if (userIdentity == null)
            {
                return false;
            }

            return Settings.UserIsAuthorizedLocally(userIdentity);
        }

        public static int GetTimeoutForUser(UserIdentitySnapshot userIdentity)
        {
            Dictionary<string, string> overrides = Settings.TimeoutOverrides;
            int timeoutMinutes = Settings.AdminRightsTimeout;

            if (userIdentity == null || overrides == null)
            {
                return timeoutMinutes;
            }

            if (overrides.ContainsKey(userIdentity.UserSid.Value))
            {
                int overrideMinutes;
                if (int.TryParse(overrides[userIdentity.UserSid.Value], out overrideMinutes))
                {
                    timeoutMinutes = Math.Max(timeoutMinutes, overrideMinutes);
                }
            }

            foreach (SecurityIdentifier sid in userIdentity.GroupSids)
            {
                if ((sid != null) && overrides.ContainsKey(sid.Value))
                {
                    int overrideMinutes;
                    if (int.TryParse(overrides[sid.Value], out overrideMinutes))
                    {
                        timeoutMinutes = Math.Max(timeoutMinutes, overrideMinutes);
                    }
                }
            }

            return timeoutMinutes;
        }

        public static int GetTimeoutForUser(WindowsIdentity userIdentity)
        {
            if (userIdentity == null)
            {
                return Settings.AdminRightsTimeout;
            }

            return GetTimeoutForUser(UserIdentitySnapshot.Capture(userIdentity));
        }
    }
}
