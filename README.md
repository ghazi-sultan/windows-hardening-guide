# Windows Hardening Guide

This project provides a beginner-friendly guide and PowerShell scripts to help harden Windows 10/11 systems for better security. It's intended for home users, students, or anyone looking to improve their Windows setup against common threats.

---

## 🔒 What is "Hardening"?

Hardening means tightening the security of your operating system to reduce its vulnerabilities. This guide helps you:

- Turn off insecure features.
- Apply safer system settings.
- Configure Windows Defender.
- Limit data sharing with Microsoft.
- Reduce attack surface (e.g. disabling PowerShell v2, unused services).

---

## 📁 What's Included

Start with the [Windows hardening guide](guide/windows-hardening-guide.md). Each PowerShell helper covers a different part of the guide.

| PowerShell helper | What it does |
| --- | --- |
| [User account security](guide/UserAccountSecurity.ps1) | Updates local account, password, and lockout settings. |
| [Network and firewall](guide/NetworkandFirewall.ps1) | Configures network profiles, remote access, SMBv1, and firewall logging. |
| [Devices and peripherals](guide/DeviceAndPeripheral.ps1) | Reviews security status and offers controls for Bluetooth networking, USB storage, and other devices. |
| [Applications and software](guide/ApplicationAndSoftware.ps1) | Configures SmartScreen and SMBv1, updates apps with Winget, and offers app removal. |
| [Logging and monitoring](guide/LoggingAndMonitoring.ps1) | Enables Logon auditing, configures log retention and PowerShell logging, and creates an Event Viewer view. |
| [Backup and recovery](guide/BackupAndRecovery.ps1) | Opens File History settings and attempts to create a system restore point. |

---

## 🛠️ How to Use

1. Read the [Windows hardening guide](guide/windows-hardening-guide.md) and choose the settings that fit your system.
2. Back up your system and create a restore point before applying changes.
3. To automate selected settings, review the relevant helper above and run it from an elevated Windows PowerShell session.

---

## 📌 Disclaimer

This project is educational and aimed at general-purpose Windows hardening. Always test changes in a safe environment before applying to production or critical systems.

---

## 📚 About the Author

I'm a self-taught cybersecurity learner and Security+ certified professional, sharing beginner-friendly tools and writeups as I learn.

---

## 📜 License

MIT License
