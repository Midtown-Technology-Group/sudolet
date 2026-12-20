namespace Sudolet.UI
{
    using System;
    using System.Windows;
    using Sudolet.UI.Core;

    public partial class UacPromptWindow : Window
    {
        private readonly UacPromptViewModel viewModel;
        private readonly bool previewMode;

        public UacPromptWindow(UacPromptViewModel viewModel, bool previewMode = true)
        {
            this.viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
            this.previewMode = previewMode;
            this.InitializeComponent();
            this.MaxHeight = Math.Max(360, SystemParameters.WorkArea.Height - 32);
            this.DataContext = this.viewModel;
            this.viewModel.Requested += this.PromptRequested;
            this.viewModel.Cancelled += this.PromptCancelled;
        }

        private void PromptRequested(object? sender, EventArgs e)
        {
            if (!this.previewMode)
            {
                this.Close();
            }
        }

        private void PromptCancelled(object? sender, EventArgs e)
        {
            this.Close();
        }

        protected override void OnClosed(EventArgs e)
        {
            this.viewModel.Requested -= this.PromptRequested;
            this.viewModel.Cancelled -= this.PromptCancelled;
            base.OnClosed(e);
        }
    }
}
