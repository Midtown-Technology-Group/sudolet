namespace Sudolet.UI
{
    using System;
    using System.Windows;
    using Microsoft.Win32;
    using Sudolet.UI.Core;

    public partial class App : Application
    {
        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            CommandLineParseResult parseResult = CommandLineParser.Parse(e.Args);
            if (!parseResult.Succeeded)
            {
                MessageBox.Show(parseResult.Error ?? "Invalid command line.", UiStrings.AppName, MessageBoxButton.OK, MessageBoxImage.Warning);
                this.Shutdown(1);
                return;
            }

            bool dark = IsSystemDarkMode();
            this.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri(dark ? "Themes/Dark.xaml" : "Themes/Light.xaml", UriKind.Relative),
            });

            ElevationSettingsAdapter settings = new ElevationSettingsAdapter();
            ElevationPromptsAdapter prompts = new ElevationPromptsAdapter(() => this.MainWindow);
            ElevationViewModel viewModel = new ElevationViewModel(
                new AdminGroupClientAdapter(),
                settings,
                prompts,
                parseResult.IsLaunchRequested ? new ShellLauncher() : null,
                parseResult.Request);
            MainWindow window = new MainWindow(viewModel);
            this.MainWindow = window;
            window.Show();
        }

        private static bool IsSystemDarkMode()
        {
            try
            {
                using (RegistryKey? key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    object? value = key?.GetValue("AppsUseLightTheme");
                    if (value is int intValue)
                    {
                        return intValue == 0;
                    }
                }
            }
            catch (Exception)
            {
            }

            return false;
        }
    }
}
