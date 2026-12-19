//
// Copyright © 2010-2025, Sinclair Community College
// Licensed under the GNU General Public License, version 3.
// See the LICENSE file in the project root for full license information.
//
// Fork modifications: KeyWindow (2026).
//

namespace KeyWindow
{
    /// <summary>
    /// Local-only administrative group operations exposed to the user UI.
    /// </summary>
    public interface IAdminGroup
    {
        void AddUserToAdministratorsGroup();

        void RemoveUserFromAdministratorsGroup(RemovalReason reason);

        bool UserIsInList();

        bool UserSessionIsInList(int sessionID);

        bool UserIsAuthorizedLocally();

        bool UserIsAuthorizedRemotely();
    }
}
