//
// Copyright 2026, Sudolet contributors.
// Licensed under the GNU General Public License, version 3.
//

namespace Sudolet
{
    /// <summary>
    /// Result of a request to grant temporary administrator rights.
    /// </summary>
    public enum ElevationStatus
    {
        /// <summary>The user was added to the tracked list and the local Administrators group.</summary>
        Granted = 0,

        /// <summary>The user is already a direct member of Administrators and was not tracked.</summary>
        AlreadyAdmin = 1,

        /// <summary>Policy does not allow this user to elevate.</summary>
        Denied = 2,

        /// <summary>The elevation request failed; the user was not left tracked.</summary>
        Failed = 3,

        /// <summary>A reason was required or did not satisfy policy.</summary>
        ReasonRequired = 4,
    }
}
