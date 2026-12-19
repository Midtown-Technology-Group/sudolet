namespace Sudolet.UI
{
    using System;
    using System.Collections.Generic;
    using System.Windows;
    using System.Windows.Controls;
    using Sudolet.UI.Core;

    public partial class ReasonDialog : Window
    {
        private readonly bool allowFreeText;
        private readonly string otherReasonText;

        public ReasonDialog(
            IReadOnlyList<string> options,
            bool allowFreeText,
            string otherReasonText,
            int maximumReasonLength)
        {
            this.allowFreeText = allowFreeText;
            this.otherReasonText = otherReasonText;
            this.InitializeComponent();
            this.DetailsBox.MaxLength = Math.Max(1, maximumReasonLength);

            foreach (string option in options)
            {
                this.ReasonCombo.Items.Add(option);
            }

            if (this.ReasonCombo.Items.Count > 0)
            {
                this.ReasonCombo.SelectedIndex = 0;
            }

            if (!allowFreeText)
            {
                this.DetailsLabel.Visibility = Visibility.Collapsed;
                this.DetailsBox.Visibility = Visibility.Collapsed;
            }

            this.UpdateState();
        }

        public string Reason { get; private set; } = string.Empty;

        private bool IsOtherSelected =>
            this.ReasonCombo.SelectedItem is string selected &&
            string.Equals(selected, this.otherReasonText, StringComparison.OrdinalIgnoreCase);

        private void ReasonComboSelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            this.UpdateState();
        }

        private void DetailsBoxTextChanged(object sender, TextChangedEventArgs e)
        {
            this.UpdateState();
        }

        private void UpdateState()
        {
            bool freeTextActive = this.allowFreeText && (this.ReasonCombo.Items.Count == 0 || this.IsOtherSelected);
            this.DetailsBox.IsEnabled = freeTextActive;
            if (!freeTextActive)
            {
                this.DetailsBox.Text = string.Empty;
            }

            bool valid;
            if (this.ReasonCombo.Items.Count == 0)
            {
                valid = this.allowFreeText && !string.IsNullOrWhiteSpace(this.DetailsBox.Text);
            }
            else if (this.IsOtherSelected)
            {
                valid = this.allowFreeText && !string.IsNullOrWhiteSpace(this.DetailsBox.Text);
            }
            else
            {
                valid = this.ReasonCombo.SelectedItem is string;
            }

            this.ContinueButton.IsEnabled = valid;
        }

        private void ContinueButtonClick(object sender, RoutedEventArgs e)
        {
            string selected = this.ReasonCombo.SelectedItem as string ?? string.Empty;
            if (selected.Length == 0 || string.Equals(selected, this.otherReasonText, StringComparison.OrdinalIgnoreCase))
            {
                string details = this.DetailsBox.Text.Trim();
                if (details.Length == 0)
                {
                    return;
                }

                this.Reason = string.IsNullOrEmpty(selected)
                    ? details
                    : string.Format("{0}: {1}", this.otherReasonText, details);
            }
            else
            {
                this.Reason = selected.Trim();
            }

            this.DialogResult = true;
        }
    }
}
