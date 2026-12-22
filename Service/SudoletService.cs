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
    using System.ComponentModel;
    using System.Collections.Generic;
    using System.Security.Principal;
    using System.ServiceProcess;
    using System.Threading.Tasks;
    using System.Security.Cryptography;
    using System.Threading;
    using Sudolet.Uac.Telemetry;

    /// <summary>
    /// This class is the Windows Service, which does privileged work
    /// on behalf of the an unprivileged user.
    /// </summary>
    public partial class SudoletService : ServiceBase
    {
        /// <summary>
        /// A timer to monitor when administrator rights should be removed.
        /// </summary>
        private readonly System.Timers.Timer removalTimer;

        /// <summary>
        /// Local named-pipe server exposed to the interactive user UI.
        /// </summary>
        private AdminGroupPipeServer namedPipeServer = null;

        private readonly ProcessWatchMonitor processWatch = new ProcessWatchMonitor();

        private readonly TelemetryHealthReporter processWatchReporter = new TelemetryHealthReporter(TimeSpan.FromMinutes(5));

        private readonly TelemetryHealthReporter uacAuditReporter = new TelemetryHealthReporter(TimeSpan.FromMinutes(5));

        private UacAuditMonitor uacAuditMonitor = null;

        private readonly object pipeServerLock = new object();
        private CancellationTokenSource pipeStartCancellation;
        private volatile bool stopping;




        /// <summary>
        /// Instantiate a new instance of the Make Me Admin Windows service.
        /// </summary>
        public SudoletService()
        {
            InitializeComponent();

            /*
            this.CanHandleSessionChangeEvent = true;
            */

            this.EventLog.Source = "Sudolet";
            this.AutoLog = false;
            this.CanShutdown = true;

            this.removalTimer = new System.Timers.Timer()
            {
                Interval = 10000,   // Raise the Elapsed event every ten seconds.
                AutoReset = false   // Restart in finally after each tick to avoid overlap.
            };
            this.removalTimer.Elapsed += RemovalTimerElapsed;
        }

        /// <summary>
        /// Handles the Elapsed event for the rights removal timer.
        /// </summary>
        /// <param name="sender">
        /// The timer whose Elapsed event is firing.
        /// </param>
        /// <param name="e">
        /// Data related to the event.
        /// </param>
        private void RemovalTimerElapsed(object sender, System.Timers.ElapsedEventArgs e)
        {
            const int ID_YES = 0x00000006;
            int MB_YESNO = 0x00000004;
            int MB_ICONINFORMATION = 0x00000040;
            int MB_DEFBUTTON2 = 0x00000100;

            try
            {
                List<User> expiredUsers;
                lock (EncryptedSettings.SyncRoot)
                {
                    EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    User[] expired = encryptedSettings.GetExpiredUsers();
                    expiredUsers = (expired == null) ? new List<User>() : new List<User>(expired);
                }

                foreach (User prin in expiredUsers)
                {
                    UserIdentitySnapshot userSnapshot = null;
                    int sendToSessionId = 0;
                    int[] currentSessionIds = LsaLogonSessions.LogonSessions.GetLoggedOnUserSessionIds();
                    if (currentSessionIds != null)
                    {
                        foreach (int sessionId in currentSessionIds)
                        {
                            SecurityIdentifier sessionSid = LsaLogonSessions.LogonSessions.GetSidForSessionId(sessionId);
                            if ((sessionSid != null) && sessionSid.Equals(prin.Sid))
                            {
                                sendToSessionId = sessionId;
                            }

                            using (WindowsIdentity sessionIdentity = LsaLogonSessions.LogonSessions.GetWindowsIdentityForSessionId(sessionId))
                            {
                                if ((sessionIdentity != null) && (sessionIdentity.User != null) && sessionIdentity.User.Equals(prin.Sid))
                                {
                                    userSnapshot = UserIdentitySnapshot.Capture(sessionIdentity);
                                }
                            }
                        }
                    }

                    bool renewed = false;
                    if ((Settings.RenewalsAllowed > 0) && (prin.RenewalsUsed < Settings.RenewalsAllowed) && (sendToSessionId > 0))
                    {
                        // TODO: Might want something other than a hard 30 seconds here.
                        LsaLogonSessions.LogonSessions.SendMessageToSession(sendToSessionId, Properties.Resources.RenewalAllowed, (MB_YESNO + MB_ICONINFORMATION + MB_DEFBUTTON2), 30, out int response);
                        if (response == ID_YES)
                        {
                            lock (EncryptedSettings.SyncRoot)
                            {
                                try
                                {
                                    EncryptedSettings latestSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                                    if (latestSettings.ContainsSID(prin.Sid))
                                    {
                                        int timeoutMinutes = AdminGroupManipulator.GetTimeoutForUser(userSnapshot);
                                        latestSettings.AddedUsers[prin.Sid].ExpirationTime = DateTime.UtcNow.AddMinutes(timeoutMinutes);
                                        latestSettings.AddedUsers[prin.Sid].RenewalsUsed++;
                                        latestSettings.Save();
                                        renewed = true;
                                    }
                                }
                                catch (Exception exception)
                                {
                                    ApplicationLog.WriteEvent(
                                        string.Format("Unable to renew administrator rights for {0}: {1}: {2}", prin.Sid, exception.GetType().Name, exception.Message),
                                        EventID.DebugMessage,
                                        System.Diagnostics.EventLogEntryType.Error);
                                }
                            }
                        }
                    }

                    if (!renewed)
                    {
                        LocalAdministratorGroup.RemoveUser(prin.Sid, RemovalReason.Timeout);

                        if ((Settings.EndRemoteSessionsUponExpiration) && (!string.IsNullOrEmpty(prin.RemoteAddress)))
                        {
                            string userName = prin.Name;
                            while (userName.LastIndexOf("\\") >= 0)
                            {
                                userName = userName.Substring(userName.LastIndexOf("\\") + 1);
                            }

                            // TODO: Log this return code if it's not a success?
                            int returnCode = 0;
                            if (!string.IsNullOrEmpty(userName))
                            {
                                returnCode = LocalAdministratorGroup.EndNetworkSession(string.Format(@"\\{0}", prin.RemoteAddress), userName);
                            }
                        }
                    }
                }

                lock (EncryptedSettings.SyncRoot)
                {
                    LocalAdministratorGroup.ValidateAllAddedUsers();
                }

                if (Settings.LogElevatedProcesses != ElevatedProcessLogging.Never)
                {
                    if (!this.processWatch.IsActive) { this.processWatch.Start(); }
                    if (this.processWatch.IsActive) { this.processWatch.LogProcesses(); }
                }
            }
            catch (Exception exception)
            {
                ApplicationLog.WriteEvent(
                    string.Format("Administrator-rights maintenance failed: {0}: {1}", exception.GetType().Name, exception.Message),
                    EventID.DebugMessage,
                    System.Diagnostics.EventLogEntryType.Error);
            }
            finally
            {
                this.ReportTelemetryHealth();

                if (!this.stopping)
                {
                    try
                    {
                        this.removalTimer.Start();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                }
            }
        }


        private void ReportTelemetryHealth()
        {
            try
            {
                TelemetryHealthSnapshot health = this.processWatch.GetHealth();
                if (this.processWatchReporter.ShouldReport(health, DateTime.UtcNow))
                {
                    TelemetryHealthLog.Write(health, EventID.DebugMessage, EventID.DebugMessage);
                }

                UacAuditMonitor uacMonitor = this.uacAuditMonitor;
                if (uacMonitor != null)
                {
                    health = uacMonitor.GetHealth();
                    if (this.uacAuditReporter.ShouldReport(health, DateTime.UtcNow))
                    {
                        TelemetryHealthLog.Write(health, EventID.UacAuditInfo, EventID.UacAuditError);
                    }
                }
            }
            catch (Exception exception)
            {
                // Runs ahead of the expiry timer restart, so nothing may escape from here.
                try
                {
                    ApplicationLog.WriteEvent(
                        string.Format("Unable to report telemetry health: {0}", exception.GetType().Name),
                        EventID.DebugMessage,
                        System.Diagnostics.EventLogEntryType.Warning);
                }
                catch (Exception)
                {
                }
            }
        }

        /// <summary>
        /// Starts the local named-pipe server used by the interactive UI.
        /// </summary>
        private void OpenNamedPipeServer()
        {
            lock (this.pipeServerLock)
            {
                if (this.stopping)
                {
                    return;
                }

                if (this.namedPipeServer != null)
                {
                    this.namedPipeServer.Stop();
                }
                this.namedPipeServer = new AdminGroupPipeServer();
                this.namedPipeServer.Start();
            }
        }

        private void StartPipeServerWithRetry()
        {
            this.pipeStartCancellation = new CancellationTokenSource();
            CancellationToken token = this.pipeStartCancellation.Token;
            Task.Run(async () =>
            {
                while (!token.IsCancellationRequested && !this.stopping)
                {
                    try
                    {
                        this.OpenNamedPipeServer();
                        return;
                    }
                    catch (Exception exception)
                    {
                        ApplicationLog.WriteEvent(
                            string.Format("Unable to start the named-pipe server; retrying in 5 seconds: {0}: {1}", exception.GetType().Name, exception.Message),
                            EventID.DebugMessage,
                            System.Diagnostics.EventLogEntryType.Warning);
                    }

                    try
                    {
                        await Task.Delay(5000, token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                }
            });
        }

        private void StopPipeServer()
        {
            CancellationTokenSource cancellation = this.pipeStartCancellation;
            this.pipeStartCancellation = null;
            if (cancellation != null)
            {
                try
                {
                    cancellation.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }
                cancellation.Dispose();
            }

            lock (this.pipeServerLock)
            {
                if (this.namedPipeServer != null)
                {
                    this.namedPipeServer.Stop();
                    this.namedPipeServer.Dispose();
                    this.namedPipeServer = null;
                }
            }
        }


        /// <summary>
        /// Handles the startup of the service. 
        /// </summary>
        /// <param name="args">
        /// Data passed the start command.
        /// </param>
        /// <remarks>
        /// This function executes when a Start command is sent to the service by the
        /// Service Control Manager (SCM) or when the operating system starts
        /// (for a service that starts automatically).
        /// </remarks>
        protected override void OnStart(string[] args)
        {
            try
            {
                base.OnStart(args);
            }
            catch (Exception)
            {
            }

            this.stopping = false;

            // Reconcile existing state and keep enforcement running even if the pipe cannot start yet.
            EncryptedSettings.EnsureSecureStorage();
            try
            {
                ApplicationLog.CreateSource();
            }
            catch (Exception exception)
            {
                try
                {
                    ApplicationLog.WriteEvent(
                        string.Format("Unable to create event source: {0}: {1}", exception.GetType().Name, exception.Message),
                        EventID.DebugMessage,
                        System.Diagnostics.EventLogEntryType.Warning);
                }
                catch (Exception)
                {
                }
            }

            try
            {
                lock (EncryptedSettings.SyncRoot)
                {
                    LocalAdministratorGroup.ValidateAllAddedUsers();
                }
            }
            catch (Exception exception)
            {
                ApplicationLog.WriteEvent(
                    string.Format("Startup user-list reconciliation failed: {0}: {1}", exception.GetType().Name, exception.Message),
                    EventID.DebugMessage,
                    System.Diagnostics.EventLogEntryType.Error);
            }

            this.removalTimer.Start();

            if ((Settings.LogElevatedProcesses != ElevatedProcessLogging.Never) && !this.processWatch.IsActive)
            {
                this.processWatch.Start();
            }

            this.StartPipeServerWithRetry();

            if (Settings.UacAuditEnabled)
            {
                try
                {
                    this.uacAuditMonitor = new UacAuditMonitor();
                    this.uacAuditMonitor.Start();
                }
                catch (Exception exception)
                {
                    this.uacAuditMonitor?.Dispose();
                    this.uacAuditMonitor = null;
                    try
                    {
                        ApplicationLog.WriteEvent(
                            string.Format("Unable to start UAC audit watcher: {0}: {1}", exception.GetType().Name, exception.Message),
                            EventID.UacAuditError,
                            System.Diagnostics.EventLogEntryType.Warning);
                    }
                    catch (Exception)
                    {
                    }
                }
            }
        }

        /// <summary>
        /// Handles the stopping of the service.
        /// </summary>
        /// <remarks>
        /// Executes when a stop command is sent to the service by the Service Control Manager (SCM).
        /// </remarks>
        private void RemoveTrackedUsers(RemovalReason reason)
        {
            try
            {
                lock (EncryptedSettings.SyncRoot)
                {
                    EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    SecurityIdentifier[] sids = encryptedSettings.AddedUserSIDs;
                    for (int i = 0; i < sids.Length; i++)
                    {
                        LocalAdministratorGroup.RemoveUser(sids[i], reason);
                    }
                }
            }
            catch (Exception exception)
            {
                ApplicationLog.WriteEvent(
                    string.Format("Unable to remove tracked administrator rights ({0}): {1}: {2}", reason, exception.GetType().Name, exception.Message),
                    EventID.UserRemovedFromAdminsFailure,
                    System.Diagnostics.EventLogEntryType.Error);
            }
        }

        private void StopUacAudit()
        {
            if (this.uacAuditMonitor != null)
            {
                try
                {
                    this.uacAuditMonitor.Dispose();
                }
                catch (Exception)
                {
                }

                TelemetryHealthLog.Write(this.uacAuditMonitor.GetHealth(), EventID.UacAuditInfo, EventID.UacAuditError);
                this.uacAuditMonitor = null;
            }
        }

        private void StopProcessWatch()
        {
            bool wasStarted = this.processWatch.GetHealth().State != TelemetryState.NotStarted;
            this.processWatch.Stop();
            if (wasStarted)
            {
                TelemetryHealthLog.Write(this.processWatch.GetHealth(), EventID.DebugMessage, EventID.DebugMessage);
            }
        }

        protected override void OnStop()
        {
            this.stopping = true;
            this.removalTimer.Stop();
            this.StopPipeServer();

            try
            {
                EncryptedSettings.RemoveOldUsersFile();
            }
            catch (Exception exception)
            {
                ApplicationLog.WriteEvent(
                    string.Format("Unable to remove legacy user list: {0}: {1}", exception.GetType().Name, exception.Message),
                    EventID.DebugMessage,
                    System.Diagnostics.EventLogEntryType.Warning);
            }

            this.RemoveTrackedUsers(RemovalReason.ServiceStopped);
            this.StopUacAudit();
            this.StopProcessWatch();
            base.OnStop();
        }

        protected override void OnShutdown()
        {
            this.stopping = true;
            this.removalTimer.Stop();
            this.StopPipeServer();
            this.RemoveTrackedUsers(RemovalReason.ServiceStopped);
            this.StopUacAudit();
            this.StopProcessWatch();
            base.OnShutdown();
        }

        /// <summary>
        /// Executes when a change event is received from a Terminal Server session.
        /// </summary>
        /// <param name="changeDescription">
        /// Identifies the type of session change and the session to which it applies.
        /// </param>
        protected override void OnSessionChange(SessionChangeDescription changeDescription)
        {
            switch (changeDescription.Reason)
            {
                // The user has logged off from a session, either locally or remotely.
                case SessionChangeReason.SessionLogoff:

                    lock (EncryptedSettings.SyncRoot)
                    {
                        EncryptedSettings encryptedSettings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                        System.Collections.Generic.List<SecurityIdentifier> sidsToRemove = new System.Collections.Generic.List<SecurityIdentifier>(encryptedSettings.AddedUserSIDs);

                        int[] sessionIds = LsaLogonSessions.LogonSessions.GetLoggedOnUserSessionIds();

                        // For any user that is still logged on, remove their SID from the list of
                        // SIDs to be removed from Administrators. That is, let the users who are still
                        // logged on stay in the Administrators group.
                        if (sessionIds != null)
                        {
                            foreach (int id in sessionIds)
                            {
                                SecurityIdentifier sid = LsaLogonSessions.LogonSessions.GetSidForSessionId(id);
                                if (sid != null)
                                {
                                    if (sidsToRemove.Contains(sid))
                                    {
                                        sidsToRemove.Remove(sid);
                                    }
                                }
                            }
                        }

                        // Process the list of SIDs to be removed from Administrators.
                        for (int i = 0; i < sidsToRemove.Count; i++)
                        {
                            if (
                                // If the user is not remote.
                                (!(encryptedSettings.ContainsSID(sidsToRemove[i]) && encryptedSettings.IsRemote(sidsToRemove[i])))
                                &&
                                // If admin rights are to be removed on logoff, or the user's rights do not expire.
                                (Settings.RemoveAdminRightsOnLogout || !encryptedSettings.GetExpirationTime(sidsToRemove[i]).HasValue)
                                )
                            {
                                LocalAdministratorGroup.RemoveUser(sidsToRemove[i], RemovalReason.UserLogoff);
                            }
                        }
                    }

                    /*
                     * In theory, this code should remove the user associated with the logoff, but it doesn't work.
                    SecurityIdentifier sid = LsaLogonSessions.LogonSessions.GetSidForSessionId(changeDescription.SessionId);
                    if (!(UserList.ContainsSID(sid) && UserList.IsRemote(sid)))
                    {
                        LocalAdministratorGroup.RemoveUser(sid, RemovalReason.UserLogoff);
                    }
                    */

                    break;

                // The user has logged on to a session, either locally or remotely.
                case SessionChangeReason.SessionLogon:


                    using (WindowsIdentity userIdentity = LsaLogonSessions.LogonSessions.GetWindowsIdentityForSessionId(changeDescription.SessionId))
                    {
                        if (null != userIdentity)
                        {
                            // If the user is in the automatic add list, then add them to the Administrators group.
                            if (
                                (Settings.AutomaticAddAllowed != null) &&
                                (Settings.AutomaticAddAllowed.Length > 0) &&
                                (Settings.UserIsAuthorizedForAutomatic(userIdentity))
                               )
                            {
                                LocalAdministratorGroup.AddUser(userIdentity, null, null);
                            }
                        }
                        else
                        {
                            ApplicationLog.WriteEvent(Properties.Resources.UserIdentifyIsNull, EventID.DebugMessage, System.Diagnostics.EventLogEntryType.Warning);
                        }
                    }

                    break;

                    /*
                    // The user has reconnected or logged on to a remote session.
                    case SessionChangeReason.RemoteConnect:
                        ApplicationLog.WriteInformationEvent(string.Format("Remote connect. Session ID: {0}", changeDescription.SessionId), EventID.SessionChangeEvent);
                        break;
                    */

                    /*
                    // The user has disconnected or logged off from a remote session.
                    case SessionChangeReason.RemoteDisconnect:
                        ApplicationLog.WriteInformationEvent(string.Format("Remote disconnect. Session ID: {0}", changeDescription.SessionId), EventID.SessionChangeEvent);
                        break;
                    */
                        
                    /*
                    // The user has locked their session.
                    case SessionChangeReason.SessionLock:
                        ApplicationLog.WriteInformationEvent(string.Format("Session lock. Session ID: {0}", changeDescription.SessionId), EventID.SessionChangeEvent);
                        break;
                    */

                    /*
                    // The user has unlocked their session.
                    case SessionChangeReason.SessionUnlock:
                        ApplicationLog.WriteInformationEvent(string.Format("Session unlock. Session ID: {0}", changeDescription.SessionId), EventID.SessionChangeEvent);
                        break;
                    */

            }

            base.OnSessionChange(changeDescription);
        }
    }
}
