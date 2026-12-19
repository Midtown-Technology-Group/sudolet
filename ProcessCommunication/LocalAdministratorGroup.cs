// 
// Copyright © 2010-2025, Sinclair Community College
// Licensed under the GNU General Public License, version 3.
// See the LICENSE file in the project root for full license information.  
//
// This file is part of Make Me Admin.
//
// Make Me Admin is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3.
//
// Make Me Admin is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Make Me Admin. If not, see <http://www.gnu.org/licenses/>.
//

namespace Sudolet
{
    using System;
    using System.Security.Principal;

    /// <summary>
    /// This class allows management of the local Administrators group.
    /// </summary>
    public static class LocalAdministratorGroup
    {
        /// <summary>
        /// The context against which all operations are performed by this class.
        /// In this case, the context is the local machine.
        /// </summary>
        //private static PrincipalContext localMachineContext = null;

        /// <summary>
        /// The security identifier (SID) of the local Administrators group.
        /// </summary>
        //private static SecurityIdentifier localAdminsGroupSid = null;

        /// <summary>
        /// Represents the local Administrators group.
        /// </summary>
        //private static GroupPrincipal localAdminGroup = null;

        /// <summary>
        /// Constructor.
        /// </summary>
        static LocalAdministratorGroup()
        {
        }

        /// <summary>
        /// Gets a context representing the local machine.
        /// </summary>
        /*
        private static PrincipalContext LocalMachineContext
        {
            get
            {
                if (localMachineContext == null)
                {
                    try
                    {
                        localMachineContext = new PrincipalContext(ContextType.Machine);
                    }
                    catch (System.ComponentModel.InvalidEnumArgumentException invalidEnumException)
                    {
                        ApplicationLog.WriteEvent(invalidEnumException.Message, EventID.DebugMessage, System.Diagnostics.EventLogEntryType.Error);
                        throw;
                    }
                    catch (ArgumentException argException)
                    {
                        ApplicationLog.WriteEvent(argException.Message, EventID.DebugMessage, System.Diagnostics.EventLogEntryType.Error);
                        throw;
                    }
                }
                return localMachineContext;
            }
        }
        */

        /// <summary>
        /// Gets the security identifier (SID) of the local Administrators group.
        /// </summary>
        private static SecurityIdentifier LocalAdminsGroupSid
        {
            get
            {
                // NOTE: We could memoize this, like below, but that does not seem necessary. It did
                // not seem to make much difference in testing.
                /*
                if (localAdminsGroupSid == null)
                {
                    localAdminsGroupSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                }
                return localAdminsGroupSid;
                */

                return new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            }
        }

        /// <summary>
        /// Gets the name of the local Administrators group.
        /// </summary>
        public static string LocalAdminGroupName
        {
            get
            {
                NTAccount localAdminsGroupAccount = (NTAccount)LocalAdminsGroupSid.Translate(typeof(NTAccount));

                string[] nameParts = localAdminsGroupAccount?.Value.Split('\\');
                if (nameParts.Length > 0)
                {
                    return (nameParts[nameParts.Length - 1]);
                }
                else
                {
                    return string.Empty;
                }
            }
        }

        /// <summary>
        /// Gets an object representing the local Administrators group.
        /// </summary>
        /*
        private static GroupPrincipal LocalAdminGroup
        {
            get
            {
                if (LocalMachineContext == null)
                {
                    ApplicationLog.WriteEvent(Properties.Resources.LocalMachineContextIsNull, EventID.DebugMessage, System.Diagnostics.EventLogEntryType.Error);
                }
                else
                {
                    if (LocalAdminsGroupSid == null)
                    {
                        ApplicationLog.WriteEvent(Properties.Resources.LocalAdminsGroupSIDIsNull, EventID.DebugMessage, System.Diagnostics.EventLogEntryType.Error);
                    }
                    else
                    {
                        if (localAdminGroup == null)
                        {
                            try
                            {
                                localAdminGroup = GroupPrincipal.FindByIdentity(LocalMachineContext, IdentityType.Sid, LocalAdminsGroupSid.Value);
                            }
                            catch (Exception exception)
                            {
                                ApplicationLog.WriteEvent(string.Format("{0}: {1}", Properties.Resources.Exception, exception.Message), EventID.DebugMessage, System.Diagnostics.EventLogEntryType.Error);
                                throw;
                            }
                        }
                    }
                }
                return localAdminGroup;
            }
        }
        */

        /// <summary>
        /// Adds a user to the local Administrators group.
        /// </summary>
        /// <param name="userIdentity">
        /// The identity of the user to be added to the Administrators group.
        /// </param>
        /// <param name="expirationTime">
        /// The date and time at which the user's administrator rights should expire.
        /// </param>
        /// <param name="remoteAddress">
        /// The address of the remote host from which a request for administrator rights came, if applicable.
        /// </param>
        public static ElevationStatus AddUser(WindowsIdentity userIdentity, DateTime? expirationTime, string remoteAddress)
        {
            return AddUser(UserIdentitySnapshot.Capture(userIdentity), expirationTime, remoteAddress);
        }

        public static ElevationStatus AddUser(UserIdentitySnapshot userIdentity, DateTime? expirationTime, string remoteAddress)
        {
            if ((userIdentity == null) || (userIdentity.UserSid == null) || (userIdentity.GroupSids == null))
            {
                return ElevationStatus.Failed;
            }

            string localAdminGroupName = LocalAdminGroupName;
            if (string.IsNullOrEmpty(localAdminGroupName))
            {
                return ElevationStatus.Failed;
            }

            bool userIsAuthorized = Settings.UserIsAuthorizedLocally(userIdentity);
            if (!string.IsNullOrEmpty(remoteAddress))
            {
                userIsAuthorized &= Settings.UserIsAuthorizedRemotely(userIdentity);
            }

            if (!userIsAuthorized)
            {
                ApplicationLog.WriteEvent(
                    string.Format("Elevation denied by policy for {0} ({1}).", userIdentity.Name, userIdentity.UserSid),
                    EventID.DebugMessage,
                    System.Diagnostics.EventLogEntryType.Warning);
                return ElevationStatus.Denied;
            }

            SecurityIdentifier userSid = userIdentity.UserSid;
            lock (EncryptedSettings.SyncRoot)
            {
                try
                {
                    EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    bool alreadyTracked = encryptedSettings.ContainsSID(userSid);
                    bool? directMember = IsDirectMemberOfLocalAdministrators(userSid);
                    if (!directMember.HasValue)
                    {
                        ApplicationLog.WriteEvent(
                            string.Format("Unable to inspect the Administrators group for {0}.", userSid),
                            EventID.UserAddedToAdminsFailure,
                            System.Diagnostics.EventLogEntryType.Error);
                        return ElevationStatus.Failed;
                    }

                    if (!alreadyTracked && directMember.Value)
                    {
                        // Membership was not created or tracked by Sudolet; do not claim it.
                        return ElevationStatus.AlreadyAdmin;
                    }

                    DateTime? previousExpiration = alreadyTracked ? encryptedSettings.GetExpirationTime(userSid) : null;
                    encryptedSettings.AddUser(userSid, userIdentity.Name, expirationTime, remoteAddress);

                    int result = AddLocalGroupMembers(localAdminGroupName, userSid);
                    if ((result == 0) || (result == 1378))
                    {
                        if ((result == 1378) && !alreadyTracked)
                        {
                            // The user became a direct member without our help; do not claim it.
                            encryptedSettings.RemoveUser(userSid);
                            return ElevationStatus.AlreadyAdmin;
                        }

                        if (result == 0)
                        {
                            ApplicationLog.WriteEvent(
                                string.Format(Properties.Resources.UserAddedToAdminsGroup, userSid, GetAccountNameFromSID(userSid)),
                                EventID.UserAddedToAdminsSuccess,
                                System.Diagnostics.EventLogEntryType.Information);
                        }

                        return ElevationStatus.Granted;
                    }

                    // Roll back only the list entry this call created or changed.
                    if (alreadyTracked)
                    {
                        encryptedSettings.AddedUsers[userSid].ExpirationTime = previousExpiration;
                        encryptedSettings.Save();
                    }
                    else
                    {
                        encryptedSettings.RemoveUser(userSid);
                    }

                    ApplicationLog.WriteEvent(
                        string.Format(Properties.Resources.AddingUserReturnedError, userSid, GetAccountNameFromSID(userSid), result),
                        EventID.UserAddedToAdminsFailure,
                        System.Diagnostics.EventLogEntryType.Warning);
                    return ElevationStatus.Failed;
                }
                catch (Exception exception)
                {
                    ApplicationLog.WriteEvent(
                        string.Format("Failed to grant administrator rights to {0}: {1}: {2}", userSid, exception.GetType().Name, exception.Message),
                        EventID.UserAddedToAdminsFailure,
                        System.Diagnostics.EventLogEntryType.Error);
                    return ElevationStatus.Failed;
                }
            }
        }

        private static bool? IsDirectMemberOfLocalAdministrators(SecurityIdentifier userSid)
        {
            SecurityIdentifier[] localAdminSids = GetLocalGroupMembers(LocalAdminGroupName);
            if (localAdminSids == null)
            {
                return null;
            }

            foreach (SecurityIdentifier sid in localAdminSids)
            {
                if ((sid != null) && sid.Equals(userSid))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Adds the given security identifier (SID) to the local Administrators group.
        /// </summary>
        private static bool AddUserToAdministrators(SecurityIdentifier userSid)
        {
            int result = AddLocalGroupMembers(LocalAdminGroupName, userSid);
            if ((result == 0) || (result == 1378))
            {
                if (result == 0)
                {
                    ApplicationLog.WriteEvent(string.Format(Properties.Resources.UserAddedToAdminsGroup, userSid, GetAccountNameFromSID(userSid)), EventID.UserAddedToAdminsSuccess, System.Diagnostics.EventLogEntryType.Information);
                }

                return true;
            }
            else
            {
                ApplicationLog.WriteEvent(string.Format(Properties.Resources.AddingUserReturnedError, userSid, GetAccountNameFromSID(userSid), result), EventID.UserAddedToAdminsFailure, System.Diagnostics.EventLogEntryType.Warning);
                return false;
            }
        }

        /// <summary>
        /// Removes the given security identifier (SID) from the local Administrators group.
        /// </summary>
        public static bool RemoveUser(SecurityIdentifier userSid, RemovalReason reason)
        {
            if (string.IsNullOrEmpty(LocalAdminGroupName) || (userSid == null))
            {
                return false;
            }

            bool result = false;
            bool shouldNotifyLogoff = false;
            lock (EncryptedSettings.SyncRoot)
            {
                try
                {
                    SecurityIdentifier[] localAdminSids = GetLocalGroupMembers(LocalAdminGroupName);
                    if (localAdminSids == null)
                    {
                        ApplicationLog.WriteEvent(
                            string.Format("Unable to inspect the Administrators group while removing {0}; keeping the user tracked.", userSid),
                            EventID.UserRemovedFromAdminsFailure,
                            System.Diagnostics.EventLogEntryType.Error);
                        return false;
                    }

                    bool inGroup = false;
                    foreach (SecurityIdentifier sid in localAdminSids)
                    {
                        if ((sid != null) && sid.Equals(userSid))
                        {
                            inGroup = true;
                            break;
                        }
                    }

                    string accountName = GetAccountNameFromSID(userSid);
                    bool removedFromGroup = false;
                    if (inGroup)
                    {
                        int removalResult = RemoveLocalGroupMembers(LocalAdminGroupName, userSid);
                        if (removalResult != 0)
                        {
                            ApplicationLog.WriteEvent(string.Format(Properties.Resources.RemovingUserReturnedError, userSid, accountName, removalResult), EventID.UserRemovedFromAdminsFailure, System.Diagnostics.EventLogEntryType.Warning);
                            return false;
                        }

                        removedFromGroup = true;
                    }

                    EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    bool wasTracked = encryptedSettings.ContainsSID(userSid);
                    if (wasTracked)
                    {
                        encryptedSettings.RemoveUser(userSid);
                    }

                    if (!removedFromGroup && !wasTracked)
                    {
                        return false;
                    }

                    if (removedFromGroup)
                    {
                        string reasonString = Properties.Resources.RemovalReasonUnknown;
                        switch (reason)
                        {
                            case RemovalReason.ServiceStopped:
                                reasonString = Properties.Resources.RemovalReasonServiceStopped;
                                break;
                            case RemovalReason.Timeout:
                                reasonString = Properties.Resources.RemovalReasonTimeout;
                                break;
                            case RemovalReason.UserLogoff:
                                reasonString = Properties.Resources.RemovalReasonUserLogoff;
                                break;
                            case RemovalReason.UserRequest:
                                reasonString = Properties.Resources.RemovalReasonUserRequest;
                                break;
                        }

                        ApplicationLog.WriteEvent(
                            string.Format(Properties.Resources.UserRemoved, userSid, accountName, reasonString),
                            EventID.UserRemovedFromAdminsSuccess,
                            System.Diagnostics.EventLogEntryType.Information);
                        shouldNotifyLogoff = (reason == RemovalReason.Timeout) && (Settings.LogOffAfterExpiration > 0);
                    }

                    result = true;
                }
                catch (Exception exception)
                {
                    ApplicationLog.WriteEvent(
                        string.Format("Unable to remove administrator rights for {0}: {1}: {2}", userSid, exception.GetType().Name, exception.Message),
                        EventID.UserRemovedFromAdminsFailure,
                        System.Diagnostics.EventLogEntryType.Error);
                    return false;
                }
            }

            if (shouldNotifyLogoff)
            {
                NotifyLogoffAfterExpiration(userSid);
            }

            return result;
        }

        private static void NotifyLogoffAfterExpiration(SecurityIdentifier userSid)
        {
            int sendToSessionId = 0;
            int[] currentSessionIds = LsaLogonSessions.LogonSessions.GetLoggedOnUserSessionIds();
            if (currentSessionIds != null)
            {
                foreach (int sessionId in currentSessionIds)
                {
                    SecurityIdentifier sessionSid = LsaLogonSessions.LogonSessions.GetSidForSessionId(sessionId);
                    if ((sessionSid != null) && sessionSid.Equals(userSid))
                    {
                        sendToSessionId = sessionId;
                        break;
                    }
                }
            }

            if (sendToSessionId <= 0)
            {
                return;
            }

            const int MB_OK = 0x0;
            const int MB_ICONWARNING = 0x00000030;
            System.Text.StringBuilder messageBuilder = new System.Text.StringBuilder();
            for (int i = 0; i < Settings.LogOffMessage.Length; i++)
            {
                if (i == (Settings.LogOffMessage.Length - 1))
                {
                    messageBuilder.Append(Settings.LogOffMessage[i]);
                }
                else
                {
                    messageBuilder.AppendLine(Settings.LogOffMessage[i]);
                }
            }

            LsaLogonSessions.LogonSessions.SendMessageToSession(sendToSessionId, messageBuilder.ToString(), (MB_OK + MB_ICONWARNING), Settings.LogOffAfterExpiration, out int response);
            LsaLogonSessions.LogonSessions.LogoffSession(sendToSessionId);
        }

        /// <summary>
        /// Validates that all of the users stored in the on-disk user list
        /// are in the local Administrators group if they're supposed to be, and vice-versa.
        /// </summary>
        public static void ValidateAllAddedUsers()
        {
            // Get a list of the users stored in the on-disk list.
            EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
            SecurityIdentifier[] addedUserList = encryptedSettings.AddedUserSIDs;

            // Get a list of the current members of the Administrators group.
            SecurityIdentifier[] localAdminSids = null;
            if ((addedUserList.Length > 0) && (!string.IsNullOrEmpty(LocalAdminGroupName)))
            {
                localAdminSids = GetLocalGroupMembers(LocalAdminGroupName);
                if (localAdminSids == null)
                {
                    ApplicationLog.WriteEvent(
                        "Unable to inspect the Administrators group while reconciling tracked users; skipping reconciliation.",
                        EventID.DebugMessage,
                        System.Diagnostics.EventLogEntryType.Error);
                    return;
                }
            }

            for (int i = 0; i < addedUserList.Length; i++)
            {
                bool sidFoundInAdminsGroup = false;
                if ((addedUserList[i] != null) && (localAdminSids != null))
                {
                    foreach (SecurityIdentifier sid in localAdminSids)
                    {
                        if ((sid != null) && sid.Equals(addedUserList[i]))
                        {
                            sidFoundInAdminsGroup = true;
                            break;
                        }
                    }

                    if (sidFoundInAdminsGroup)
                    {  // User's SID was found in the local administrators group.

                        DateTime? expirationTime = encryptedSettings.GetExpirationTime(addedUserList[i]);

                        if (expirationTime.HasValue)
                        { // The user's rights expire at some point.
                            if (expirationTime.Value > DateTime.UtcNow)
                            { // The user's administrator rights expire in the future.

                                // Nothing to do here, since the user is already in the administrators group.

                            }
                            else
                            { // The user's administrator rights have expired.
                                LocalAdministratorGroup.RemoveUser(addedUserList[i], RemovalReason.Timeout);
                            }
                        }

                        else
                        { // The user's rights never expire.

                            UserIdentitySnapshot userSnapshot = GetSessionIdentitySnapshot(addedUserList[i]);

                            if (
                                (Settings.AutomaticAddAllowed != null) &&
                                (Settings.AutomaticAddAllowed.Length > 0) &&
                                (Settings.UserIsAuthorizedForAutomatic(userSnapshot))
                               )
                            { // The user is an automatically-added user.

                                // Nothing to do here. The user is an automatically-added one, and their rights don't expire.
                            }
                            else
                            { // The user is not an automatically-added user.

                                // Users who are not automatically added should not have non-expiring rights. Remove this user.
                                LocalAdministratorGroup.RemoveUser(addedUserList[i], RemovalReason.Timeout);
                            }
                        }
                    }
                    else
                    { // User's SID was not found in the local administrators group.

                        DateTime? expirationTime = encryptedSettings.GetExpirationTime(addedUserList[i]);

                        if (expirationTime.HasValue)
                        { // The user's rights expire at some point.
                            if (expirationTime.Value > DateTime.UtcNow)
                            { // The user's administrator rights expire in the future.
                                string accountName = GetAccountNameFromSID(addedUserList[i]);
                                if (Settings.OverrideRemovalByOutsideProcess)
                                {
                                    ApplicationLog.WriteEvent(string.Format(Properties.Resources.UserRemovedByOutsideProcess + " " + Properties.Resources.AddingUserBackToAdministrators, addedUserList[i], string.IsNullOrEmpty(accountName) ? Properties.Resources.UnknownAccount : accountName), EventID.UserRemovedByExternalProcess, System.Diagnostics.EventLogEntryType.Information);
                                    AddUserToAdministrators(addedUserList[i]);
                                }
                                else
                                {
                                    ApplicationLog.WriteEvent(string.Format(Properties.Resources.UserRemovedByOutsideProcess + " " + Properties.Resources.RemovingUserFromList, addedUserList[i], string.IsNullOrEmpty(accountName) ? Properties.Resources.UnknownAccount : accountName), EventID.UserRemovedByExternalProcess, System.Diagnostics.EventLogEntryType.Information);
                                    encryptedSettings.RemoveUser(addedUserList[i]);
                                }
                            }
                            else
                            { // The user's administrator rights have expired.
                              // No need to remove from the administrators group, as we already know the SID
                              // is not present in the group.

                                encryptedSettings.RemoveUser(addedUserList[i]);

                            }
                        }
                        else
                        { // The user's rights never expire.

                            UserIdentitySnapshot userSnapshot = GetSessionIdentitySnapshot(addedUserList[i]);

                            if (
                                (Settings.AutomaticAddAllowed != null) &&
                                (Settings.AutomaticAddAllowed.Length > 0) &&
                                (Settings.UserIsAuthorizedForAutomatic(userSnapshot))
                               )
                            { // The user is an automatically-added user.

                                // The users rights do not expire, but they are an automatically-added user and are missing
                                // from the Administrators group. Add the user back in.

                                AddUserToAdministrators(addedUserList[i]);
                            }
                            else
                            { // The user is not an automatically-added user.

                                // The user is not in the Administrators group now, but they are
                                // listed as having non-expiring rights, even though they are not
                                // automatically added. This should never really happen, but
                                // just in case, we'll remove them from the on-disk user list.
                                encryptedSettings.RemoveUser(addedUserList[i]);

                            }

                        }
                    }
                }
            }
        }


        private static UserIdentitySnapshot GetSessionIdentitySnapshot(SecurityIdentifier sid)
        {
            int[] loggedOnSessionIDs = LsaLogonSessions.LogonSessions.GetLoggedOnUserSessionIds();
            if (loggedOnSessionIDs == null)
            {
                return null;
            }

            foreach (int sessionId in loggedOnSessionIDs)
            {
                using (WindowsIdentity identity = LsaLogonSessions.LogonSessions.GetWindowsIdentityForSessionId(sessionId))
                {
                    if ((identity != null) && (identity.User != null) && identity.User.Equals(sid))
                    {
                        return UserIdentitySnapshot.Capture(identity);
                    }
                }
            }

            return null;
        }

        /// <summary>
        /// Gets the human-friendly account name corresponding to a given
        /// security identifier (SID).
        /// </summary>
        /// <param name="sid">
        /// The security identifier (SID) for which the account name should be retrieved.
        /// </param>
        /// <returns>
        /// Returns a string containing the name of the account corresponding to the given
        /// SID. If the account name cannot be determined or the SID does not belong to a
        /// valid Windows account, null is returned.
        /// </returns>
        internal static string GetAccountNameFromSID(SecurityIdentifier sid)
        {
            if (sid.IsAccountSid() && sid.IsValidTargetType(typeof(NTAccount)))
            {
                try
                {
                    try
                    {
                        NTAccount account = (NTAccount)sid.Translate(typeof(NTAccount));
                        return account.Value;
                    }
                    catch (System.SystemException)
                    {
                        return null;
                    }
                }
                catch (IdentityNotMappedException)
                { // Some or all identity references could not be translated.
                    return null;
                }
                catch (System.ArgumentNullException)
                { // The target translation type is null.
                    return null;
                }
                catch (System.ArgumentException)
                { // The target translation type is not an IdentityReference type.
                    return null;
                }
                catch (System.SystemException)
                { // A Win32 error code was returned.
                    return null;
                }
            }
            else
            {
                return null;
            }
        }

        /*
        /// <summary>
        /// Gets the security identifier (SID) corresponding to a given sid string or account name.
        /// </summary>
        /// <param name="accountName">
        /// The SID string or account name that the SID should be retrieved for.
        /// Environment Variables will be expanded out. The following formats are accepted:
        ///  * S-1-5-32-545 (local, domain or well-known SID)
        ///  * DOMAIN\xxxxx (domain user or group)
        ///  * .\\xxxx or %COMPUTERNAME%\\xxxx (local user or group - also accepts explicitly using the computer name)
        ///  * NT AUTHORITY\INTERACTIVE, BUILTIN\Users, etc (well-known names)
        ///  * xxxxx (search for local, domain or well-known user or group)
        /// </param>
        /// <returns>
        /// Returns a security identifier (SID) corresponding to a given sid string or account name.
        /// If the account name doesn't exist, null is returned.
        /// </returns>
        internal static SecurityIdentifier GetSIDFromAccountName(string accountName)
        {
            try
            {
                // string sidPattern = @"^S-\d-\d+-(\d+-){1,14}\d+$"; // Does not match SIDs such as S-1-5-113
                string sidPattern = @"^S-\d-\d+(-\d+){1,15}$";
                bool isSid = System.Text.RegularExpressions.Regex.IsMatch(accountName, sidPattern);

                if (isSid)
                {
                    return new SecurityIdentifier(accountName);
                }
                else
                {
                    string resolvedAccountName = Environment.ExpandEnvironmentVariables(accountName.Replace(".\\", "%COMPUTERNAME%\\"));
                    NTAccount account = new NTAccount(resolvedAccountName);
                    SecurityIdentifier sid = (SecurityIdentifier)account?.Translate(typeof(SecurityIdentifier));
                    return sid;
                }
            }
            catch (IdentityNotMappedException)
            { // Some or all identity references could not be translated.
                return null;
            }
            catch (System.ArgumentNullException)
            { // The target translation type is null.
                return null;
            }
            catch (System.ArgumentException)
            { // The target translation type is not an IdentityReference type.
                return null;
            }
            catch (System.SystemException)
            { // A Win32 error code was returned.
                return null;
            }
        }
        */

        /*
        public static bool CurrentUserIsMember()
        {
            bool isMember = false;

            List<SecurityIdentifier> userSids = Shared.GetAuthorizationGroups(WindowsIdentity.GetCurrent(TokenAccessLevels.Read));

            foreach (SecurityIdentifier sid in userSids)
            {
                isMember = sid.Equals(localAdminsGroupSid);
                if (isMember) { break; }
            }

            return isMember;
        }
        */

        /// <summary>
        /// Adds a security identifier (SID) to a local security group.
        /// </summary>
        /// <param name="GroupName">
        /// The name of the group to which the SID is to be added.
        /// </param>
        /// <param name="memberSid">
        /// The security identifier (SID) to be added to the local group.
        /// </param>
        /// <returns>
        /// If the addition of the group member is successful, this function returns
        /// zero (0). Otherwise, a non-zero value is returned.
        /// </returns>
        private static int AddLocalGroupMembers(string GroupName, SecurityIdentifier memberSid)
        {
            int returnValue = -1;
            NativeMethods.LOCALGROUP_MEMBERS_INFO_0 newMemberInfo = new NativeMethods.LOCALGROUP_MEMBERS_INFO_0();
            byte[] binarySid = new byte[memberSid.BinaryLength];
            memberSid.GetBinaryForm(binarySid, 0);

            IntPtr unmanagedPointer = System.Runtime.InteropServices.Marshal.AllocHGlobal(binarySid.Length);
            System.Runtime.InteropServices.Marshal.Copy(binarySid, 0, unmanagedPointer, binarySid.Length);
            newMemberInfo.lgrmi0_sid = unmanagedPointer;
            returnValue = NativeMethods.NetLocalGroupAddMembers(null, GroupName, 0, ref newMemberInfo, 1);
            System.Runtime.InteropServices.Marshal.FreeHGlobal(unmanagedPointer);
            return returnValue;
        }

        /// <summary>
        /// Removes a security identifier (SID) from a local security group.
        /// </summary>
        /// <param name="GroupName">
        /// The name of the group from which the SID is to be removed.
        /// </param>
        /// <param name="memberSid">
        /// The security identifier (SID) to be removed from the local group.
        /// </param>
        /// <returns>
        /// If the removal of the group member is successful, this function returns
        /// zero (0). Otherwise, a non-zero value is returned.
        /// </returns>
        private static int RemoveLocalGroupMembers(string GroupName, SecurityIdentifier memberSid)
        {
            int returnValue = -1;
            NativeMethods.LOCALGROUP_MEMBERS_INFO_0 memberInfo = new NativeMethods.LOCALGROUP_MEMBERS_INFO_0();
            byte[] binarySid = new byte[memberSid.BinaryLength];
            memberSid.GetBinaryForm(binarySid, 0);

            IntPtr unmanagedPointer = System.Runtime.InteropServices.Marshal.AllocHGlobal(binarySid.Length);
            System.Runtime.InteropServices.Marshal.Copy(binarySid, 0, unmanagedPointer, binarySid.Length);
            memberInfo.lgrmi0_sid = unmanagedPointer;
            returnValue = NativeMethods.NetLocalGroupDelMembers(null, GroupName, 0, ref memberInfo, 1);
            System.Runtime.InteropServices.Marshal.FreeHGlobal(unmanagedPointer);
            return returnValue;
        }

        /// <summary>
        /// Retrieves a list of the members of a particular local group in the security database.
        /// </summary>
        /// <param name="GroupName">
        /// The name of the local group whose members are to be listed.
        /// </param>
        /// <returns>
        /// Returns an array of security identifiers (SIDs), each representing a group member.
        /// </returns>
        private static SecurityIdentifier[] GetLocalGroupMembers(string GroupName)
        {
            IntPtr buffer = IntPtr.Zero;
            IntPtr resume = IntPtr.Zero;
            try
            {
                int val = NativeMethods.NetLocalGroupGetMembers(null, GroupName, 0, out buffer, -1, out int entriesRead, out int totalEntries, resume);
                if (val != 0)
                {
                    return null;
                }

                if (entriesRead <= 0)
                {
                    return Array.Empty<SecurityIdentifier>();
                }

                SecurityIdentifier[] returnValue = new SecurityIdentifier[entriesRead];
                NativeMethods.LOCALGROUP_MEMBERS_INFO_0[] members = new NativeMethods.LOCALGROUP_MEMBERS_INFO_0[entriesRead];
                IntPtr iter = buffer;
                for (int i = 0; i < entriesRead; i++)
                {
                    members[i] = (NativeMethods.LOCALGROUP_MEMBERS_INFO_0)System.Runtime.InteropServices.Marshal.PtrToStructure(iter, typeof(NativeMethods.LOCALGROUP_MEMBERS_INFO_0));
                    iter = (IntPtr)((long)iter + System.Runtime.InteropServices.Marshal.SizeOf(typeof(NativeMethods.LOCALGROUP_MEMBERS_INFO_0)));
                    if (members[i].lgrmi0_sid != IntPtr.Zero)
                    {
                        returnValue[i] = new SecurityIdentifier(members[i].lgrmi0_sid);
                    }
                    else
                    {
                        returnValue[i] = null;
                    }
                }

                return returnValue;
            }
            catch (Exception)
            {
                return null;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    NativeMethods.NetApiBufferFree(buffer);
                }
            }
        }

        /// <summary>
        /// Determines whether the given WindowsIdentity is directly a member
        /// of the local Administrators group.
        /// </summary>
        /// <param name="userIdentity">
        /// The WindowsIdentity whose group membership is to be checked.
        /// </param>
        /// <returns>
        /// Returns true if the given WindowsIdentity is specifically listed in
        /// the group membership of the local Administrators group.
        /// </returns>
        /// <remarks>
        /// A given user is considered a direct member of the
        /// Administrators group if they are specifically listed in the group's
        /// membership.
        /// </remarks>
        public static bool IsMemberOfAdministratorsDirectly(WindowsIdentity userIdentity)
        {
            SecurityIdentifier[] localAdminSids = GetLocalGroupMembers(LocalAdminGroupName);

            bool isMember = false;
            if (localAdminSids == null)
            {
                return false;
            }

            foreach (SecurityIdentifier sid in localAdminSids)
            {
                isMember = (sid != null) && sid.Equals(userIdentity.User);
                if (isMember) { break; }
            }

            return isMember;
        }

        /// <summary>
        /// Determines whether the given WindowsIdentity is a member of the local
        /// Administrators group, either directly or via nested group memberships.
        /// </summary>
        /// <param name="userIdentity">
        /// The WindowsIdentity whose group membership is to be checked.
        /// </param>
        /// <returns>
        /// Returns true if the given WindowsIdentity is a member of the local
        /// Administrators group in any way (specifically listed or via nested groups).
        /// </returns>
        public static bool IsMemberOfAdministrators(WindowsIdentity userIdentity)
        {
            bool isMember = IsMemberOfAdministratorsDirectly(userIdentity);

            if (!isMember)
            {
                SecurityIdentifier[] localAdminSids = GetLocalGroupMembers(LocalAdminGroupName);
                if (localAdminSids == null)
                {
                    return false;
                }

                // We can't use userIdentity.Groups here, because it does not include group memberships
                // that are used for deny-only.
                SecurityIdentifier[] groupSids = LsaLogonSessions.LogonSessions.GetGroupMemberships(userIdentity.Token);
                if (groupSids == null)
                {
                    return false;
                }

                foreach (SecurityIdentifier userGroupSid in groupSids)
                {
                    foreach (SecurityIdentifier adminSid in localAdminSids)
                    {
                        isMember |= adminSid.Equals(userGroupSid);
                        if (isMember) { break; }
                    }
                    if (isMember) { break; }
                }
            }

            return isMember;
        }


        // TODO: This function doesn't really belong here.
        /// <summary>
        /// Ends a network session between this computer and a remote host.
        /// </summary>
        /// <param name="remoteHost">
        /// The name of the computer of the client to disconnect.
        /// </param>
        /// <param name="userName">
        /// The name of the user whose session is to be terminated.
        /// </param>
        /// <returns>
        /// If this function succeeds, the return value is zero (0).
        /// </returns>
        public static int EndNetworkSession(string remoteHost, string userName)
        {
            return NativeMethods.NetSessionDel(null, remoteHost, userName);
        }
    }
}
