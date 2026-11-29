package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

// Envia notificação através do notify-send do cinnamon do linux mint


func notifyBlocked(p Process, enabled bool) {
	if !enabled {
		return
	}

	// Target desktop user.
	u, err := user.Lookup("alpha")
	if err != nil {
		log.Println("Notification user:", err)
		return
	}

	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		log.Println("Invalid UID:", err)
		return
	}

	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		log.Println("Invalid GID:", err)
		return
	}

	title := "TXT Guard - Acesso bloqueado"

	body := fmt.Sprintf(
		"Processo: %s\nPID: %d\nExecutável: %s",
		p.Name,
		p.PID,
		p.Path,
	)

	cmd := exec.Command(
		"notify-send",
		"--app-name=TXT Guard",
		"--urgency=critical",
		"--icon=dialog-warning",
		title,
		body,
	)

	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: uint32(uid),
			Gid: uint32(gid),
		},
	}

	runtimeDir := "/run/user/" + u.Uid

	cmd.Env = append(os.Environ(),
		"HOME="+u.HomeDir,
		"USER=alpha",
		"LOGNAME=alpha",
		"XDG_RUNTIME_DIR="+runtimeDir,
		"DBUS_SESSION_BUS_ADDRESS=unix:path="+runtimeDir+"/bus",
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("Notification error: %v | %s", err, output)
	}
}
