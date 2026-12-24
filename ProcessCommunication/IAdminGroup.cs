//
// Copyright © 2010-2025, Sinclair Community College
// Licensed under the GNU General Public License, version 3.
// See the LICENSE file in the project root for full license information.
//
// Fork modifications: Sudolet (2026).
//

namespace Sudolet
{
    /// <summary>
    /// Local-only administrative group operations exposed to the user UI.
    /// </summary>
    public interface IAdminGroup
    {
        ElevationStatus AddUserToAdministratorsGroup(string reason);

        bool RemoveUserFromAdministratorsGroup(RemovalReason reason);

        bool UserIsInList();

        bool UserIsAuthorizedLocally();

        bool AuditLaunchTarget(string targetPath);
    }
}
