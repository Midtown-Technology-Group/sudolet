namespace Sudolet.UI
{
    using System;
    using System.IO;
    using System.Windows;
    using System.Windows.Media;
    using System.Windows.Media.Imaging;
    using System.Windows.Threading;
    using Microsoft.Win32;
    using Sudolet.Policy;
    using Sudolet.Uac;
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

            if (parseResult.Mode == UiMode.UacPreview || parseResult.Mode == UiMode.RenderUacPreview)
            {
                this.StartUacPreview(parseResult);
                return;
            }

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

        private void StartUacPreview(CommandLineParseResult parseResult)
        {
            CreateUacDemo(parseResult.UacDemoDecision, out UacRequestFacts facts, out UacRuleEvaluation evaluation);
            UacPromptViewModel viewModel = new UacPromptViewModel(facts, evaluation);
            UacPromptWindow window = new UacPromptWindow(viewModel, previewMode: true);
            this.MainWindow = window;

            if (parseResult.Mode == UiMode.RenderUacPreview)
            {
                string outputPath = parseResult.RenderOutputPath ?? "uac-preview.png";
                window.Show();
                this.Dispatcher.BeginInvoke(
                    new Action(() =>
                    {
                        try
                        {
                            RenderWindowToPng(window, outputPath);
                            window.Close();
                            this.Shutdown(0);
                        }
                        catch (Exception exception)
                        {
                            try
                            {
                                File.WriteAllText(outputPath + ".error.txt", exception.ToString());
                            }
                            catch (Exception)
                            {
                            }

                            window.Close();
                            this.Shutdown(1);
                        }
                    }),
                    DispatcherPriority.ApplicationIdle);
                return;
            }

            window.Show();
        }

        private static void CreateUacDemo(UacRuleAction decision, out UacRequestFacts facts, out UacRuleEvaluation evaluation)
        {
            if (decision == UacRuleAction.Deny)
            {
                facts = new UacRequestFacts
                {
                    TargetPath = @"C:\Users\jdoe\AppData\Local\Temp\installer.exe",
                    CommandLine = "\"C:\\Users\\jdoe\\AppData\\Local\\Temp\\installer.exe\" /S",
                    Publisher = null,
                    Sha256 = "9a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b",
                    UserName = "ACME\\jdoe",
                    SessionId = 2,
                };
            }
            else
            {
                facts = new UacRequestFacts
                {
                    TargetPath = @"C:\Program Files\Contoso\Setup.exe",
                    CommandLine = "\"C:\\Program Files\\Contoso\\Setup.exe\" --install /quiet",
                    Publisher = "Contoso Software Ltd",
                    Sha256 = "6f1c5b2a9d0e4c7b8a3f2e1d0c9b8a7f6e5d4c3b2a1908f7e6d5c4b3a2918070",
                    UserName = "ACME\\jdoe",
                    SessionId = 2,
                };
            }

            evaluation = new UacRuleEvaluation
            {
                Decision = decision,
                Mode = "audit",
                Enforced = false,
            };

            if (decision == UacRuleAction.Allow)
            {
                evaluation.MatchedRuleId = "allow-contoso-installer";
                evaluation.MatchedRuleName = "Allow Contoso installers";
                evaluation.MatchedAction = UacRuleAction.Allow;
            }
            else if (decision == UacRuleAction.Deny)
            {
                evaluation.MatchedRuleId = "deny-temp-executables";
                evaluation.MatchedRuleName = "Block executables in user temp folders";
                evaluation.MatchedAction = UacRuleAction.Deny;
            }
        }

        private static void RenderWindowToPng(Window window, string outputPath)
        {
            window.UpdateLayout();
            FrameworkElement root = (FrameworkElement)window.Content;
            root.UpdateLayout();
            int width = Math.Max(1, (int)Math.Ceiling(root.ActualWidth));
            int height = Math.Max(1, (int)Math.Ceiling(root.ActualHeight));
            RenderTargetBitmap bitmap = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render(root);
            PngBitmapEncoder encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            string? directory = Path.GetDirectoryName(Path.GetFullPath(outputPath));
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            using (FileStream stream = File.Create(outputPath))
            {
                encoder.Save(stream);
            }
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
