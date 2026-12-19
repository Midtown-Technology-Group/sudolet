namespace Sudolet.UI
{
    using System;
    using System.Drawing;
    using System.Windows;
    using System.Windows.Threading;
    using Forms = System.Windows.Forms;
    using Sudolet.UI.Core;

    public partial class MainWindow : Window
    {
        private readonly ElevationViewModel viewModel;
        private readonly DispatcherTimer refreshTimer;
        private readonly Forms.NotifyIcon trayIcon;
        private readonly Forms.ContextMenuStrip trayMenu;
        private bool isClosed;

        public MainWindow(ElevationViewModel viewModel)
        {
            this.viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
            this.InitializeComponent();
            this.DataContext = this.viewModel;

            this.trayMenu = new Forms.ContextMenuStrip();
            this.trayMenu.Items.Add(UiStrings.TrayOpen, null, (sender, args) => this.ShowFromTray());
            this.trayMenu.Items.Add(UiStrings.TrayExit, null, (sender, args) => this.Close());

            this.trayIcon = new Forms.NotifyIcon
            {
                Icon = LoadApplicationIcon(),
                Text = UiStrings.AppName,
                ContextMenuStrip = this.trayMenu,
                Visible = false,
            };
            this.trayIcon.DoubleClick += (sender, args) => this.ShowFromTray();

            this.viewModel.AdministratorGranted += this.AdministratorGranted;
            this.viewModel.AdministratorRemoved += this.AdministratorRemoved;
            this.viewModel.TargetLaunched += this.TargetLaunched;

            this.refreshTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(5),
            };
            this.refreshTimer.Tick += this.RefreshTimerTick;
            this.Loaded += this.MainWindowLoaded;
            this.Closed += this.MainWindowClosed;
        }

        private static Icon? LoadApplicationIcon()
        {
            string? processPath = Environment.ProcessPath;
            return string.IsNullOrEmpty(processPath) ? null : System.Drawing.Icon.ExtractAssociatedIcon(processPath);
        }

        private async void MainWindowLoaded(object sender, RoutedEventArgs e)
        {
            await this.viewModel.InitializeAsync().ConfigureAwait(true);
            if (this.isClosed)
            {
                return;
            }

            this.refreshTimer.Start();
            if (!this.isClosed && this.viewModel.ShouldAutoStart && this.viewModel.GrantCommand.CanExecute(null))
            {
                await this.viewModel.GrantCommand.ExecuteAsync(null).ConfigureAwait(true);
            }
        }

        private void TargetLaunched(object? sender, EventArgs e)
        {
            this.Close();
        }

        private async void RefreshTimerTick(object? sender, EventArgs e)
        {
            await this.viewModel.RefreshAsync().ConfigureAwait(true);
        }

        private void AdministratorGranted(object? sender, EventArgs e)
        {
            this.ShowTrayMessage(UiStrings.AdministratorTitle, UiStrings.TrayGrantedMessage);
            this.Hide();
        }

        private void AdministratorRemoved(object? sender, EventArgs e)
        {
            this.ShowTrayMessage(UiStrings.AdministratorTitle, UiStrings.TrayRemovedMessage);
        }

        private void ShowTrayMessage(string title, string message)
        {
            this.trayIcon.Visible = true;
            this.trayIcon.ShowBalloonTip(5000, title, message, Forms.ToolTipIcon.Info);
        }

        private void ShowFromTray()
        {
            this.Show();
            this.WindowState = WindowState.Normal;
            this.Activate();
        }

        private void MainWindowClosed(object? sender, EventArgs e)
        {
            this.isClosed = true;
            if (this.viewModel.GrantCommand.IsRunning)
            {
                this.viewModel.GrantCommand.Cancel();
            }

            this.refreshTimer.Stop();
            this.refreshTimer.Tick -= this.RefreshTimerTick;
            this.viewModel.AdministratorGranted -= this.AdministratorGranted;
            this.viewModel.AdministratorRemoved -= this.AdministratorRemoved;
            this.viewModel.TargetLaunched -= this.TargetLaunched;
            this.trayIcon.Visible = false;
            this.trayIcon.Dispose();
            this.trayMenu.Dispose();
        }
    }
}
