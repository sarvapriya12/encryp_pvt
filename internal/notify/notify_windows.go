//go:build windows

package notify

import (
	"context"
	"os/exec"
	"syscall"
)

// toast is fixed text: the title and body come from the environment. The
// identity below is the one Windows PowerShell registers, so a toast from an
// unpackaged program shows without installing anything.
const toast = `
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$t = $xml.GetElementsByTagName('text')
$t.Item(0).InnerText = $env:ENCRYPP_NOTIFY_TITLE
$t.Item(1).InnerText = $env:ENCRYPP_NOTIFY_BODY
$n = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show($n)
`

// noConsole keeps a console window from flashing up for the helper.
const noConsole = 0x08000000

func (system) Notify(ctx context.Context, title, body string) error {
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", toast)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: noConsole}
	return run(ctx, cmd, Clean(title, titleRunes), Clean(body, bodyRunes))
}
