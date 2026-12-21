package main

// Bilgisayar açılınca Geçit'i yönetici yetkisiyle başlatma (arayüz açılmadan).
//   Windows: Görev Zamanlayıcı (oturum açılınca, en yüksek yetki)
//   macOS:   /Library/LaunchDaemons/app.gecit.plist
//   Linux:   systemd hizmeti gecit-app.service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func autostartEnv() map[string]string {
	env := map[string]string{"GECIT_HOME": appDir()}
	for _, k := range []string{"SUDO_UID", "SUDO_GID", "SUDO_USER"} {
		if v := os.Getenv(k); v != "" {
			env[k] = v
		}
	}
	return env
}

func platAutostart(enable bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	switch runtime.GOOS {
	case "windows":
		if !enable {
			out, err := hiddenCmd("schtasks", "/Delete", "/F", "/TN", "Gecit").CombinedOutput()
			if err != nil && !strings.Contains(strings.ToLower(string(out)), "cannot find") && !strings.Contains(string(out), "bulunamıyor") {
				return fmt.Errorf("schtasks: %s", strings.TrimSpace(string(out)))
			}
			return nil
		}
		args := []string{"/Create", "/F", "/TN", "Gecit", "/SC", "ONLOGON", "/RL", "HIGHEST",
			"/TR", `"` + exe + `" app -no-browser`}
		if u := os.Getenv("USERNAME"); u != "" {
			if d := os.Getenv("USERDOMAIN"); d != "" {
				u = d + `\` + u
			}
			args = append(args, "/RU", u, "/IT")
		}
		if out, err := hiddenCmd("schtasks", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("schtasks: %s", strings.TrimSpace(string(out)))
		}
		return nil
	case "darwin":
		const f = "/Library/LaunchDaemons/app.gecit.plist"
		if !enable {
			os.Remove(f)
			return nil
		}
		var env strings.Builder
		for k, v := range autostartEnv() {
			fmt.Fprintf(&env, "\t\t<key>%s</key><string>%s</string>\n", k, xmlEscape(v))
		}
		plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>app.gecit</string>
	<key>ProgramArguments</key><array><string>` + xmlEscape(exe) + `</string><string>app</string><string>-no-browser</string></array>
	<key>EnvironmentVariables</key>
	<dict>
` + env.String() + `	</dict>
	<key>RunAtLoad</key><true/>
</dict>
</plist>
`
		return os.WriteFile(f, []byte(plist), 0o644)
	default:
		const f = "/etc/systemd/system/gecit-app.service"
		if !enable {
			exec.Command("systemctl", "disable", "gecit-app.service").Run()
			os.Remove(f)
			exec.Command("systemctl", "daemon-reload").Run()
			return nil
		}
		if _, err := exec.LookPath("systemctl"); err != nil {
			return fmt.Errorf("systemd bulunamadı / systemd not found")
		}
		var env strings.Builder
		for k, v := range autostartEnv() {
			fmt.Fprintf(&env, "Environment=%q\n", k+"="+v)
		}
		unit := "[Unit]\nDescription=Geçit (masaüstü / desktop)\nAfter=network-online.target\nWants=network-online.target\n\n" +
			"[Service]\nExecStart=" + exe + " app -no-browser\n" + env.String() + "Restart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n"
		if err := os.WriteFile(f, []byte(unit), 0o644); err != nil {
			return err
		}
		exec.Command("systemctl", "daemon-reload").Run()
		if out, err := exec.Command("systemctl", "enable", "gecit-app.service").CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
