//
// Copyright © 2010-2025, Sinclair Community College
// Licensed under the GNU General Public License, version 3.
// See the LICENSE file in the project root for full license information.
//
// Fork modifications: KeyWindow (2026).
//

namespace KeyWindow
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
        public void AddUserToAdministratorsGroup(WindowsIdentity userIdentity, string remoteAddress = null)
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

        public void RemoveUserFromAdministratorsGroup(WindowsIdentity userIdentity, RemovalReason reason)
        {
            if (userIdentity != null)
            {
                LocalAdministratorGroup.RemoveUser(userIdentity.User, reason);
            }
        }

        public bool UserIsInList(WindowsIdentity userIdentity)
        {
            if (userIdentity == null)
            {
                return false;
            }

            EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
            return encryptedSettings.ContainsSID(userIdentity.User);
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

        public bool UserIsAuthorizedLocally(WindowsIdentity userIdentity)
        {
            if (userIdentity == null)
            {
                return false;
            }

            return Settings.UserIsAuthorizedLocally(userIdentity);
        }

        public bool UserIsAuthorizedRemotely(WindowsIdentity userIdentity)
        {
            if (userIdentity == null)
            {
                return false;
            }

            return Settings.UserIsAuthorizedRemotely(userIdentity);
        }

        public static int GetTimeoutForUser(WindowsIdentity userIdentity)
        {
            Dictionary<string, string> overrides = Settings.TimeoutOverrides;
            int timeoutMinutes = Settings.AdminRightsTimeout;

            if (userIdentity == null || overrides == null)
            {
                return timeoutMinutes;
            }

            if (userIdentity.User != null && overrides.ContainsKey(userIdentity.User.Value))
            {
                int overrideMinutes;
                if (int.TryParse(overrides[userIdentity.User.Value], out overrideMinutes))
                {
                    timeoutMinutes = Math.Max(timeoutMinutes, overrideMinutes);
                }
            }

            foreach (SecurityIdentifier sid in userIdentity.Groups)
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
    }
}
