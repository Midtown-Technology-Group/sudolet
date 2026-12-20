namespace Sudolet
{
    using System;
    using System.IO;
    using System.Security.AccessControl;
    using System.Security.Cryptography;
    using System.Security.Principal;
    using System.Xml;
    using System.Xml.Serialization;

    /// <summary>
    /// This class stores application data in an encrypted file.
    /// </summary>
    [Serializable]
    [XmlRootAttribute("applicationSettings")]
    public class EncryptedSettings
    {
        /// <summary>
        /// The path of the file containing the settings.
        /// </summary>
        private string filePath;

        /// <summary>
        /// The list of users that have been added to the
        /// local Administrators group.
        /// </summary>
        [XmlArray("addedUsers")]
        [XmlArrayItem("user")]
        public UserList AddedUsers { get; set; }

        /// <summary>
        /// Constructor.
        /// </summary>
        /// <remarks>
        /// This constructor is used by the serialization process.
        /// </remarks>
        public EncryptedSettings()
        {
            this.filePath = EncryptedSettings.SettingsFilePath;
            if (this.AddedUsers == null)
            {
                this.AddedUsers = new UserList();
            }
        }

        /// <summary>
        /// Constructor.
        /// </summary>
        /// <param name="filePath">
        /// The path of a file containing an XML-serialized EncryptedSettings object.
        /// </param>
        public EncryptedSettings(string filePath)
        {
            if (this.AddedUsers == null)
            {
                this.AddedUsers = new UserList();
            }
            this.filePath = filePath;
            if (System.IO.File.Exists(filePath) || System.IO.File.Exists(filePath + ".bak"))
            {
                this.Load(filePath);
            }
            else
            {
                if (this.AddedUsers == null)
                {
                    this.AddedUsers = new UserList();
                }
            }

            /*
            try
            {
                RemoveOldUsersFile();
            }
            catch (Exception) { }
            */
        }

        /// <summary>
        /// Serializes all read-modify-write operations on the persisted user list.
        /// </summary>
        public static readonly object SyncRoot = new object();

        private static bool storageVerified;
        private static byte[] storageEntropy;

        /// <summary>
        /// Verifies or creates the ProgramData storage directory with a protected ACL
        /// granting only SYSTEM and Administrators access. Runs once per process.
        /// </summary>
        public static void EnsureSecureStorage()
        {
            lock (SyncRoot)
            {
                if (storageVerified)
                {
                    return;
                }

                string filePath = SettingsFilePath;
                string directoryPath = Path.GetDirectoryName(filePath);
                SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                bool isSystem;
                using (WindowsIdentity current = WindowsIdentity.GetCurrent())
                {
                    isSystem = current.IsSystem;
                }

                if (Directory.Exists(directoryPath))
                {
                    DirectoryInfo existingDirectory = new DirectoryInfo(directoryPath);
                    if ((existingDirectory.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        if (!isSystem)
                        {
                            throw new InvalidOperationException("The Sudolet data directory must not be a reparse point.");
                        }

                        Directory.Delete(directoryPath, false);
                    }
                    else
                    {
                        DirectorySecurity existingSecurity = existingDirectory.GetAccessControl();
                        SecurityIdentifier existingOwner = existingSecurity.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                        if ((existingOwner == null) || (!existingOwner.Equals(system) && !existingOwner.Equals(admins)))
                        {
                            if (!isSystem)
                            {
                                throw new InvalidOperationException("The Sudolet data directory owner is not SYSTEM or Administrators.");
                            }

                            string quarantineDirectory = directoryPath + ".untrusted-" + Guid.NewGuid().ToString("N");
                            Directory.Move(directoryPath, quarantineDirectory);
                            LogStorageWarning("Quarantined untrusted Sudolet data directory.");
                        }
                    }
                }

                Directory.CreateDirectory(directoryPath);
                DirectoryInfo directory = new DirectoryInfo(directoryPath);
                if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidOperationException("The Sudolet data directory must not be a reparse point.");
                }

                DirectorySecurity currentDirectorySecurity = directory.GetAccessControl();
                SecurityIdentifier directoryOwner = currentDirectorySecurity.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                if ((directoryOwner == null) || (!directoryOwner.Equals(system) && !directoryOwner.Equals(admins)))
                {
                    if (!isSystem)
                    {
                        throw new InvalidOperationException("The Sudolet data directory owner is not SYSTEM or Administrators.");
                    }

                    directoryOwner = system;
                }

                DirectorySecurity directorySecurity = new DirectorySecurity();
                directorySecurity.SetOwner(directoryOwner);
                directorySecurity.SetAccessRuleProtection(true, false);
                InheritanceFlags inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                directorySecurity.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
                directorySecurity.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
                directory.SetAccessControl(directorySecurity);

                string temporaryPath = filePath + ".tmp";
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }

                HardenExistingFile(new FileInfo(filePath), system, admins, isSystem);
                HardenExistingFile(new FileInfo(filePath + ".bak"), system, admins, isSystem);

                string entropyPath = GetEntropyFilePath();
                HardenExistingFile(new FileInfo(entropyPath), system, admins, isSystem);
                if (!File.Exists(entropyPath))
                {
                    byte[] newEntropy = RandomNumberGenerator.GetBytes(32);
                    using (FileStream stream = new FileStream(entropyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        stream.Write(newEntropy, 0, newEntropy.Length);
                        stream.Flush(true);
                    }
                }

                byte[] entropy = File.ReadAllBytes(entropyPath);
                if (entropy.Length < 16)
                {
                    throw new InvalidOperationException("The Sudolet storage entropy file is invalid.");
                }

                storageEntropy = entropy;
                storageVerified = true;
            }
        }

        private static void LogStorageWarning(string message)
        {
            try
            {
                ApplicationLog.WriteEvent(message, EventID.DebugMessage, System.Diagnostics.EventLogEntryType.Warning);
            }
            catch (Exception)
            {
            }
        }

        private static string GetEntropyFilePath()
        {
            return Path.Combine(Path.GetDirectoryName(SettingsFilePath), "entropy.bin");
        }

        private static byte[] GetStorageEntropy()
        {
            EnsureSecureStorage();
            return storageEntropy ?? throw new InvalidOperationException("Sudolet storage entropy is unavailable.");
        }

        /// <summary>
        /// Returns a copy of the protected storage entropy for keyed audit hashes.
        /// </summary>
        public static byte[] GetStorageEntropyCopy()
        {
            return (byte[])GetStorageEntropy().Clone();
        }

        private static void HardenExistingFile(FileInfo file, SecurityIdentifier system, SecurityIdentifier admins, bool isSystem)
        {
            if (!file.Exists)
            {
                return;
            }

            bool reparse = (file.Attributes & FileAttributes.ReparsePoint) != 0;
            if (reparse)
            {
                if (!isSystem)
                {
                    throw new InvalidOperationException("A Sudolet data file is a reparse point.");
                }

                file.MoveTo(file.FullName + ".untrusted-" + Guid.NewGuid().ToString("N"));
                LogStorageWarning("Quarantined untrusted Sudolet data file: " + file.Name);
                return;
            }

            FileSecurity existingFileSecurity = file.GetAccessControl();
            SecurityIdentifier fileOwner = existingFileSecurity.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            bool trustedOwner = (fileOwner != null) && (fileOwner.Equals(system) || fileOwner.Equals(admins));
            if (!trustedOwner)
            {
                if (!isSystem)
                {
                    throw new InvalidOperationException("A Sudolet data file is not trusted.");
                }

                file.MoveTo(file.FullName + ".untrusted-" + Guid.NewGuid().ToString("N"));
                LogStorageWarning("Quarantined untrusted Sudolet data file: " + file.Name);
                return;
            }

            FileSecurity fileSecurity = new FileSecurity();
            fileSecurity.SetOwner(fileOwner);
            fileSecurity.SetAccessRuleProtection(true, false);
            fileSecurity.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
            fileSecurity.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
            file.SetAccessControl(fileSecurity);
        }

        /// <summary>
        /// Gets the path of the file in which settings are stored.
        /// </summary>
        public static string SettingsFilePath
        {
            get
            {
                const string EncryptedSettingsFile = "users.xml";
                string filePath = System.IO.Path.Combine(System.Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Sudolet");
                filePath = System.IO.Path.Combine(filePath, EncryptedSettingsFile);
                return filePath;
            }
        }

        private static string OldSettingsFilePath
        {
            get
            {
                const string EncryptedSettingsFile = "users.xml";
                string filePath = System.IO.Path.Combine(System.Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Sudolet");
                filePath = System.IO.Path.Combine(filePath, EncryptedSettingsFile);
                return filePath;
            }
        }

        public static void RemoveOldUsersFile()
        {
            try
            {
                if (System.IO.File.Exists(OldSettingsFilePath)) { System.IO.File.Delete(OldSettingsFilePath); }

                string parentPath = System.IO.Path.GetDirectoryName(OldSettingsFilePath);
                if ((System.IO.Directory.Exists(parentPath)) && (System.IO.Directory.GetFileSystemEntries(parentPath).Length == 0))
                {
                    System.IO.Directory.Delete(parentPath, false);
                }
            }
            catch (Exception)
            {
                throw;
            }
        }

        public static void RemoveAllSettings()
        {
            try
            {
                System.IO.File.Delete(EncryptedSettings.SettingsFilePath);

                string parentPath = System.IO.Path.GetDirectoryName(EncryptedSettings.SettingsFilePath);
                if ((System.IO.Directory.Exists(parentPath)) && (System.IO.Directory.GetFileSystemEntries(parentPath).Length == 0))
                {
                    System.IO.Directory.Delete(parentPath, false);
                }
            }
            catch (Exception)
            {
                throw;
            }
        }
        

        /// <summary>
        /// Adds a user to the list of users that have been added to the Administrators group.
        /// </summary>
        /// <param name="userIdentity">
        /// A WindowsIdentity object representing the user who is to be added to the list.
        /// </param>
        /// <param name="expirationTime">
        /// The date and time at which the user's administrator rights expire.
        /// </param>
        /// <param name="remoteAddress">
        /// The remote host from which the request for administrator rights came.
        /// </param>
        public void AddUser(WindowsIdentity userIdentity, DateTime? expirationTime, string remoteAddress)
        {
            this.AddUser(userIdentity.User, userIdentity.Name, expirationTime, remoteAddress);
        }

        public void AddUser(SecurityIdentifier userSecurityIdentifier, string userName, DateTime? expirationTime, string remoteAddress)
        {
            if (this.AddedUsers.Contains(userSecurityIdentifier))
            { // The user is already in the list.
                if (this.AddedUsers[userSecurityIdentifier].ExpirationTime.HasValue)
                {
                    if (expirationTime.HasValue)
                    {
                        // Choose the earlier of the two expiration times.
                        this.AddedUsers[userSecurityIdentifier].ExpirationTime = DateTime.FromFileTimeUtc(Math.Min(expirationTime.Value.ToUniversalTime().ToFileTimeUtc(), this.AddedUsers[userSecurityIdentifier].ExpirationTime.Value.ToUniversalTime().ToFileTimeUtc()));
                    }
                    else
                    { // expirationTime doesn't have a value, but the currently-stored user does.
                        // Err on the side of safety, and keep the currently-stored value.
                    }
                }
                else if (expirationTime.HasValue)
                { // The currently-stored user does not have an expiration value, but expirationTime does.
                    this.AddedUsers[userSecurityIdentifier].ExpirationTime = expirationTime;
                }
            }
            else
            { // The user is not already in the list.
                this.AddedUsers.Add(new User(userSecurityIdentifier, userName, expirationTime, remoteAddress));
            }
            this.Save();
        }

        /// <summary>
        /// Removes a user from the list of added users.
        /// </summary>
        /// <param name="userSecurityIdentifier">
        /// The security identifier (SID) of the user to be removed.
        /// </param>
        public void RemoveUser(SecurityIdentifier userSecurityIdentifier)
        {
            if (this.AddedUsers.Contains(userSecurityIdentifier))
            {
                this.AddedUsers.Remove(userSecurityIdentifier);
                this.Save();
            }
        }

        /// <summary>
        /// Gets the date and time at which the given user's administrator rights expire.
        /// </summary>
        /// <param name="sid">
        /// The security identifier (SID) of the user in question.
        /// </param>
        /// <returns>
        /// Returns a DateTime object indicating when the user's administrator rights expire.
        /// If the user is not in the list of added users, null is returned.
        /// </returns>
        public DateTime? GetExpirationTime(SecurityIdentifier sid)
        {
            if (this.AddedUsers.Contains(sid))
            {
                return this.AddedUsers[sid].ExpirationTime;
            }
            else
            {
                return null;
            }
        }

        /// <summary>
        /// Gets an array of security identifiers (SIDs), each one representing
        /// a user in the list of added users.
        /// </summary>
        [XmlIgnore]
        public SecurityIdentifier[] AddedUserSIDs
        {
            get
            {
                return this.AddedUsers.GetSIDs();
            }
        }

        /// <summary>
        /// Gets a value indicating whether the given user is in the list.
        /// </summary>
        /// <param name="sid">
        /// The security identifier (SID) of the user to be found.
        /// </param>
        /// <returns>
        /// Returns true if the user is in the list of added users.
        /// </returns>
        public bool ContainsSID(SecurityIdentifier sid)
        {
            return this.AddedUsers.Contains(sid);
        }

        /// <summary>
        /// Gets an array of users whose administrator rights have expired.
        /// </summary>
        /// <returns>
        /// Returns an array containing the set of users whose rights have expired.
        /// If the list of users is null, a null array is returned.
        /// </returns>
        public User[] GetExpiredUsers()
        {
            if (this.AddedUsers == null)
            {
                return null;
            }
            else
            {
                return this.AddedUsers.GetExpiredUsers();
            }
        }

        /// <summary>
        /// Gets a value indicating whether the given user's administrator rights
        /// are the result of a remote request.
        /// </summary>
        /// <param name="sid">
        /// The security identifier (SID) of the user in question.
        /// </param>
        /// <returns>
        /// Returns true if the request for administrator rights for the given users
        /// was from a remote host.
        /// </returns>
        public bool IsRemote(SecurityIdentifier sid)
        {
            return this.AddedUsers.IsRemote(sid);
        }

        /// <summary>
        /// Gets an XML serializer for the EncryptedSettings class.
        /// </summary>
        public static XmlSerializer Serializer
        {
            get
            {
                XmlSerializer serializer = new XmlSerializer(typeof(EncryptedSettings));
                return serializer;
            }
        }

        /// <summary>
        /// Saves the settings to the default file path.
        /// </summary>
        public void Save()
        {
            this.Save(EncryptedSettings.SettingsFilePath);
        }

        /// <summary>
        /// Saves the application settings to the specified file.
        /// </summary>
        /// <param name="filePath">
        /// The path of the file to which settings are to be saved.
        /// </param>
        private void Save(string filePath)
        {
            if (string.Equals(filePath, SettingsFilePath, StringComparison.OrdinalIgnoreCase))
            {
                EnsureSecureStorage();
            }

            byte[] plaintextBytes;
            using (MemoryStream plaintextStream = new MemoryStream())
            {
                using (XmlTextWriter plaintextWriter = new XmlTextWriter(plaintextStream, System.Text.Encoding.Unicode))
                {
                    XmlSerializer serializer = EncryptedSettings.Serializer;
                    lock (serializer)
                    {
                        plaintextWriter.Indentation = 0;
                        plaintextWriter.Formatting = System.Xml.Formatting.None;
                        serializer.Serialize(plaintextWriter, this);
                    }
                }

                plaintextBytes = plaintextStream.ToArray();
            }

            byte[] entropy = string.Equals(filePath, SettingsFilePath, StringComparison.OrdinalIgnoreCase) ? GetStorageEntropy() : null;
            byte[] ciphertextBytes = ProtectedData.Protect(plaintextBytes, entropy, DataProtectionScope.LocalMachine);
            string directoryPath = Path.GetDirectoryName(filePath);
            Directory.CreateDirectory(directoryPath);

            string temporaryPath = filePath + ".tmp";
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }

            try
            {
                using (FileStream stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    stream.Write(ciphertextBytes, 0, ciphertextBytes.Length);
                    stream.Flush(true);
                }

                if (File.Exists(filePath))
                {
                    File.Replace(temporaryPath, filePath, filePath + ".bak", true);
                }
                else
                {
                    File.Move(temporaryPath, filePath);
                }
            }
            finally
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
        }

        /// <summary>
        /// Loads application settings from the specified file.
        /// </summary>
        /// <param name="filePath">
        /// The path of the file from which settings should be loaded.
        /// </param>
        private void Load(string filePath)
        {
            bool isDefaultPath = string.Equals(filePath, SettingsFilePath, StringComparison.OrdinalIgnoreCase);
            if (isDefaultPath)
            {
                EnsureSecureStorage();
            }

            if (!File.Exists(filePath))
            {
                string missingBackup = filePath + ".bak";
                if (isDefaultPath && File.Exists(missingBackup))
                {
                    this.AddedUsers = ReadUserList(missingBackup, GetStorageEntropy());
                    return;
                }

                this.AddedUsers = new UserList();
                return;
            }

            Exception primaryError;
            try
            {
                this.AddedUsers = ReadUserList(filePath, isDefaultPath ? GetStorageEntropy() : null);
                return;
            }
            catch (Exception exception)
            {
                primaryError = exception;
            }

            string backupPath = filePath + ".bak";
            if (File.Exists(backupPath))
            {
                try
                {
                    this.AddedUsers = ReadUserList(backupPath, isDefaultPath ? GetStorageEntropy() : null);
                    try
                    {
                        ApplicationLog.WriteEvent(
                            "The Sudolet user list was corrupt; recovered the previous backup.",
                            EventID.DebugMessage,
                            System.Diagnostics.EventLogEntryType.Warning);
                    }
                    catch (Exception)
                    {
                    }

                    return;
                }
                catch (Exception backupError)
                {
                    throw new InvalidDataException("The Sudolet user list and its backup could not be loaded.", new AggregateException(primaryError, backupError));
                }
            }

            throw new InvalidDataException("The Sudolet user list could not be loaded.", primaryError);
        }

        private static UserList ReadUserList(string path, byte[] entropy)
        {
            byte[] ciphertextBytes = File.ReadAllBytes(path);
            byte[] plaintextBytes = ProtectedData.Unprotect(ciphertextBytes, entropy, DataProtectionScope.LocalMachine);
            EncryptedSettings deserializedSettings;
            using (MemoryStream plaintextStream = new MemoryStream(plaintextBytes))
            using (XmlTextReader reader = new XmlTextReader(plaintextStream))
            {
                XmlSerializer serializer = EncryptedSettings.Serializer;
                lock (serializer)
                {
                    deserializedSettings = (EncryptedSettings)serializer.Deserialize(reader);
                }
            }

            if (deserializedSettings == null || deserializedSettings.AddedUsers == null)
            {
                throw new InvalidDataException("The Sudolet user list is empty or invalid.");
            }

            return deserializedSettings.AddedUsers;
        }

        /*
        /// <summary>
        /// Computes the SHA-1 hash for the file with the given path.
        /// </summary>
        /// <param name="filePath">
        /// The path of the file to be hashed.
        /// </param>
        /// <returns>
        /// The SHA-1 hash of the file, or null if the file could not be hashed.
        /// </returns>
        /// <remarks>
        /// The returned hash is in lower case without dashes.
        /// </remarks>
        private static string ComputeHash(System.IO.Stream stream)
        {
            // Create an object for computing SHA-1 hashes.
            System.Security.Cryptography.SHA256Managed sha256 = new System.Security.Cryptography.SHA256Managed();

            // Create a hash of the streams's contents.
            byte[] hashArray;
            stream.Seek(0, System.IO.SeekOrigin.Begin);
            hashArray = sha256.ComputeHash(stream);
            //stream.Close();

            string hashString = System.BitConverter.ToString(hashArray).Replace("-", null).ToLower(System.Globalization.CultureInfo.CurrentCulture);

            // Convert the byte array to a string. Remove the dashes. Convert the string to lower case.
            return hashString;
        }

        
        private static string ComputeHash(string filePath)
        {
            string returnString = string.Empty;
            // If the given file exists, try to compute a hash of its contents.
            if (System.IO.File.Exists(filePath))
            {
                try
                {
                    // Create a stream by opening the file for reading.
                    System.IO.FileStream stream = System.IO.File.OpenRead(filePath);
                    returnString = ComputeHash(stream);
                    stream.Close();
                    return returnString;
                }
                catch
                {
                    throw;
                }
            }
            else
            {
                return string.Empty;
            }
    
        }
        

        private static string ComputeHash(byte[] bytes)
        {
            string returnValue = string.Empty;
            System.IO.MemoryStream ms = new System.IO.MemoryStream(bytes);
            returnValue = ComputeHash(ms);
            ms.Close();
            return returnValue;
        }
        */
    }
}