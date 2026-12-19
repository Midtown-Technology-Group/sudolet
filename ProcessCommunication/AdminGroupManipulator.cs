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
        public void AddUserToAdministratorsGroup(UserIdentitySnapshot userIdentity, string remoteAddress = null)
        {
            if (userIdentity == null)
            {
                return;
            }

            if (!string.IsNullOrEmpty(remoteAddress))
            {
                ApplicationLog.WriteEvent(
                    string.Format(Properties.Resources.RequestSentFromHost, remoteAddress),
                    EventID.RemoteRequestInformation,
                    EventLogEntryType.Information);
            }

            int timeoutMinutes = GetTimeoutForUser(userIdentity);
            DateTime expirationTime = DateTime.Now.AddMinutes(timeoutMinutes);
            LocalAdministratorGroup.AddUser(userIdentity, expirationTime, remoteAddress);
        }

        public void RemoveUserFromAdministratorsGroup(UserIdentitySnapshot userIdentity, RemovalReason reason)
        {
            if (userIdentity != null)
            {
                LocalAdministratorGroup.RemoveUser(userIdentity.UserSid, reason);
            }
        }

        public bool UserIsInList(UserIdentitySnapshot userIdentity)
        {
            if (userIdentity == null)
            {
                return false;
            }

            EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
            return encryptedSettings.ContainsSID(userIdentity.UserSid);
        }

        public bool UserSessionIsInList(int sessionID)
        {
            SecurityIdentifier sid = LsaLogonSessions.LogonSessions.GetSidForSessionId(sessionID);
            if (sid == null)
            {
                return false;
            }

            EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
            return encryptedSettings.ContainsSID(sid);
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
                if (overrides.ContainsKey(sid.Value))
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
