
package main

import (
	"fmt"
	"log"
	"os/exec"
)

func notifyBlocked(p Process, enabled bool) {
	if !enabled {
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

	if err := cmd.Start(); err != nil {
		log.Println("Notification error:", err)
		return
	}

	go func() {
		if err := cmd.Wait(); err != nil {
			log.Println("Notification process:", err)
		}
	}()
}
