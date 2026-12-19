//
// Copyright 2026, Sudolet contributors.
// Licensed under the GNU General Public License, version 3.
//

namespace Sudolet
{
    using System;
    using System.Collections.Generic;
    using System.Linq;
    using System.Runtime.InteropServices;
    using System.Security.Principal;

    /// <summary>
    /// Immutable snapshot of a client token captured while impersonating. Authorization and
    /// state changes happen after impersonation has been reverted, as the service account.
    /// </summary>
    public sealed class UserIdentitySnapshot
    {
        public static readonly SecurityIdentifier InteractiveSid = new SecurityIdentifier("S-1-5-4");
        public static readonly SecurityIdentifier RemoteInteractiveSid = new SecurityIdentifier("S-1-5-14");

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool IsTokenRestricted(IntPtr tokenHandle);

        public UserIdentitySnapshot(
            SecurityIdentifier userSid,
            string name,
            IReadOnlyCollection<SecurityIdentifier> groupSids,
            bool isRestricted = false)
        {
            this.UserSid = userSid ?? throw new ArgumentNullException(nameof(userSid));
            this.Name = string.IsNullOrWhiteSpace(name) ? userSid.Value : name;
            this.GroupSids = groupSids ?? Array.Empty<SecurityIdentifier>();
            this.IsRestricted = isRestricted;
        }

        public SecurityIdentifier UserSid { get; }

        public string Name { get; }

        public IReadOnlyCollection<SecurityIdentifier> GroupSids { get; }

        public bool IsRestricted { get; }

        public bool IsInteractive => this.GroupSids.Any(sid => sid != null && sid.Equals(InteractiveSid));

        public bool IsRemoteInteractive => this.GroupSids.Any(sid => sid != null && sid.Equals(RemoteInteractiveSid));

        public static UserIdentitySnapshot Capture(WindowsIdentity identity)
        {
            if (identity == null)
            {
                throw new ArgumentNullException(nameof(identity));
            }

            string name = null;
            try
            {
                name = identity.Name;
            }
            catch (Exception)
            {
                name = identity.User?.Value;
            }

            bool isRestricted = false;
            try
            {
                isRestricted = IsTokenRestricted(identity.Token);
            }
            catch (Exception)
            {
            }

            HashSet<SecurityIdentifier> groups = new HashSet<SecurityIdentifier>();
            SecurityIdentifier[] tokenGroups = null;
            try
            {
                tokenGroups = LsaLogonSessions.LogonSessions.GetGroupMemberships(identity.Token);
            }
            catch (Exception)
            {
                tokenGroups = null;
            }

            if (tokenGroups != null && tokenGroups.Length > 0)
            {
                foreach (SecurityIdentifier groupSid in tokenGroups)
                {
                    if (groupSid != null)
                    {
                        groups.Add(groupSid);
                    }
                }
            }
            else if (identity.Groups != null)
            {
                foreach (IdentityReference group in identity.Groups)
                {
                    try
                    {
                        groups.Add((SecurityIdentifier)group.Translate(typeof(SecurityIdentifier)));
                    }
                    catch (Exception)
                    {
                    }
                }
            }

            return new UserIdentitySnapshot(identity.User, name, groups, isRestricted);
        }
    }
}
