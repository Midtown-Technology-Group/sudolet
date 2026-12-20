namespace Sudolet.UI.Core
{
    public static class UiStrings
    {
        public const string AppName = "Sudolet";
        public const string Tagline = "Temporary administrator access";
        public const string CheckingStatus = "Checking administrator status...";
        public const string StandardUserTitle = "Standard user";
        public const string StandardUserDetail = "Need to install or update an application? Request temporary administrator access below.";
        public const string UnauthorizedTitle = "Elevation not available";
        public const string UnauthorizedDetail = "Your account is not authorized to request administrator rights on this device. Contact IT if you need access.";
        public const string AdministratorTitle = "Administrator access active";
        public const string AdministratorDetail = "You can now run administrator tasks. Access ends automatically when the timer expires or when you sign out.";
        public const string GrantButton = "Grant administrator rights";
        public const string LaunchButton = "Launch as administrator";
        public const string RemoveButton = "Remove administrator rights";
        public const string FooterNote = "Elevation requests are logged. Access is time-limited.";
        public const string Granting = "Granting administrator rights...";
        public const string Removing = "Removing administrator rights...";
        public const string GrantFailed = "Unable to grant administrator rights.";
        public const string AlreadyAdmin = "You already have administrator rights on this device.";
        public const string ElevationDenied = "Your account is not authorized to request administrator rights on this device.";
        public const string RemoveFailed = "Unable to remove administrator rights.";
        public const string ServiceUnavailable = "The Sudolet service is unavailable. Contact IT.";
        public const string AuthenticationCancelled = "Authentication was cancelled.";
        public const string ReasonRequired = "A reason is required to request administrator rights.";
        public const string OtherReason = "Other";
        public const string ReasonDialogTitle = "Why do you need administrator rights?";
        public const string ReasonDialogPrompt = "Choose a reason or enter one below.";
        public const string ReasonFreeTextLabel = "Details";
        public const string ContinueButton = "Continue";
        public const string CancelButton = "Cancel";
        public const string CredentialsTitle = "Confirm your identity";
        public const string CredentialsPrompt = "Enter your Windows credentials to request administrator rights.";
        public const string TrayGrantedMessage = "You now have administrator rights. They end automatically when the timer expires or when you sign out.";
        public const string TrayRemovedMessage = "Administrator rights were removed.";
        public const string TrayOpen = "Open Sudolet";
        public const string TrayExit = "Exit";
        public const string TargetLabel = "Target: ";
        public const string LaunchCancelled = "Launch was cancelled.";
        public const string LaunchFailed = "Unable to launch the selected target.";
        public const string UacPromptTitle = "Approve elevated access";
        public const string UacKicker = "SUDOLET ACCESS REQUEST";
        public const string UacAuditBadge = "AUDIT PREVIEW";
        public const string UacProductDescriptor = "Endpoint privilege control";
        public const string UacAuditBanner = "Audit mode preview: native Windows UAC is unchanged and no rule is enforced yet.";
        public const string UacSubtitle = "This application wants administrator access on this device.";
        public const string UacRequestAccess = "Request access";
        public const string UacCancel = "Cancel";
        public const string UacReasonLabel = "Why does this app need administrator access?";
        public const string UacReasonHint = "Add a short reason for this request...";
        public const string UacPublisherPrefix = "Publisher: ";
        public const string UacPublisherUnknown = "Publisher: unknown (unsigned or not inspected)";
        public const string UacHashPrefix = "SHA-256: ";
        public const string UacHashUnavailable = "SHA-256 unavailable";
        public const string UacUserPrefix = "Requested by: ";
        public const string UacUserUnknown = "Requested by: unknown";
        public const string UacCommandLabel = "Resolved command";
        public const string UacAllowTitle = "Rule would allow";
        public const string UacDenyTitle = "Rule would block";
        public const string UacPromptTitleDecision = "No allow/deny rule";
        public const string UacDefaultDecision = "Default flow: ask the user";
        public const string UacSubmitted = "Request captured in preview.";
        public const string UacReasonRequired = "Enter a short reason to continue.";
    }
}
