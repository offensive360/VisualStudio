using EnvDTE;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Offensive360.VSExt.Helpers;
using Offensive360.VSExt.Properties;
using System;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows;

namespace Offensive360.VSExt
{
    internal class SettingDialogPage : UIElementDialogPage
    {
        public const string PageName = "General";

        private SettingDialogControl dialogControl;

        protected override UIElement Child
        {
            get
            {
                if (dialogControl == null)
                {
                    dialogControl = new SettingDialogControl();
                }
                return dialogControl;
            }
        }

        protected override void OnActivate(CancelEventArgs e)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            base.OnActivate(e);

            // The suppression list (.SASTO360\sastIgnore) belongs to the solution and is never removed from here.
            dialogControl.txtAccessToken.Text = Settings.Default.AccessToken;
            dialogControl.txtBaseUrl.Text = Settings.Default.BaseUrl;
        }

        protected override void OnApply(PageApplyEventArgs e)
        {
            if (e.ApplyBehavior == ApplyKind.Apply)
            {
                Settings.Default.AccessToken = dialogControl.txtAccessToken.Text;
                Settings.Default.BaseUrl = dialogControl.txtBaseUrl.Text;
                Settings.Default.Save();
            }

            base.OnApply(e);
        }
    }
}
