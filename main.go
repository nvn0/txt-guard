package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const metadataSize = 24

type Config struct {
	Target    string   `json:"target"`
	Mode      string   `json:"mode"`
	Notifications bool `json:"notifications"`
	Whitelist []string `json:"whitelist"`
}

type Process struct {
	PID  int
	PPID string // parent PID
	Name string
	Path string
}

func loadConfig() (Config, error) {
	var cfg Config

	data, err := os.ReadFile("config.json")
	if err != nil {
		return cfg, err
	}

	err = json.Unmarshal(data, &cfg)
	if err != nil {
		return cfg, err
	}

	cfg.Target, err = filepath.EvalSymlinks(cfg.Target)
	if err != nil {
		return cfg, err
	}

	for i, path := range cfg.Whitelist {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return cfg, fmt.Errorf("whitelist %s: %w", path, err)
		}
		cfg.Whitelist[i] = resolved
	}

	if cfg.Mode != "interactive" && cfg.Mode != "block" {
    	return cfg, fmt.Errorf("invalid mode %q: use interactive or block", cfg.Mode)
	}

	return cfg, nil
}

func getProcess(pid int) Process {
	p := Process{PID: pid}

	base := fmt.Sprintf("/proc/%d", pid)

	p.Path, _ = os.Readlink(base + "/exe")

	name, _ := os.ReadFile(base + "/comm")
	p.Name = strings.TrimSpace(string(name))

	status, _ := os.ReadFile(base + "/status")

	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "PPid:") {
			p.PPID = strings.TrimSpace(
				strings.TrimPrefix(line, "PPid:"),
			)
			break
		}
	}

	return p
}

// Return true se o programa estiver na whitelist
func isAllowed(path string, whitelist []string) bool {
	for _, allowed := range whitelist {
		if path == allowed {
			return true
		}
	}
	return false
}

// envia FAN_ALLOW ou FAN_DENY ao kernel.
func answer(fanFD, eventFD int, allow bool) error {
	response := make([]byte, 8)

	binary.NativeEndian.PutUint32(
		response[0:4],
		uint32(eventFD),
	)

	result := uint32(unix.FAN_DENY)
	if allow {
		result = uint32(unix.FAN_ALLOW)
	}

	binary.NativeEndian.PutUint32(response[4:8], result)

	n, err := unix.Write(fanFD, response)
	if err != nil {
		return err
	}
	if n != len(response) {
		return fmt.Errorf("incomplete fanotify response")
	}

	return nil
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal("Configuration error: ", err)
	}

	logFile, err := os.OpenFile("access.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer logFile.Close()

	logger := log.New(logFile, "", log.LstdFlags|log.Lmicroseconds)

	if os.Geteuid() != 0 {
		log.Fatal("Run this program with sudo.")
	}

	// FAN_CLASS_CONTENT is required for permission events. fanFD inicia a comunicação com o subsistema fanotify do kernel
	fanFD, err := unix.FanotifyInit(
		uint(unix.FAN_CLOEXEC|unix.FAN_CLASS_CONTENT),
		uint(unix.O_RDONLY|unix.O_CLOEXEC),
	)
	if err != nil {
		log.Fatal("fanotify_init: ", err)
	}
	defer unix.Close(fanFD)

	// Monitor only the configured file. Identifica o ficheiro através do inode e recebe um file descriptor quando à uma tentiva de abertura
	err = unix.FanotifyMark(
		fanFD,
		unix.FAN_MARK_ADD|unix.FAN_MARK_INODE,
		uint64(unix.FAN_OPEN_PERM),// parte responsável por pedir autorização sobre a abertura do ficheiro, e coloca o processo que está a abrir em fila do fanotify, ficando "bloqueado"
		unix.AT_FDCWD,
		cfg.Target,
	)
	if err != nil {
		log.Fatal("fanotify_mark: ", err)
	}

	fmt.Println("TXT Guard started")
	fmt.Println("Target:", cfg.Target)
	fmt.Printf("Whitelist entries: %d\n", len(cfg.Whitelist))
	fmt.Println("Waiting for file access events...")
	fmt.Println()

	reader := bufio.NewReader(os.Stdin)
	buffer := make([]byte, 8192) // serve para receber os eventos do kernel com info de aberturas do ficheiro

	for {
		n, err := unix.Read(fanFD, buffer)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			log.Fatal("fanotify read: ", err)
		}

		for offset := 0; offset < n; {
			if n-offset < metadataSize {
				break
			}

			event := buffer[offset:]

			eventLen := int(binary.NativeEndian.Uint32(event[0:4]))
			version := event[4]
			eventFD := int(int32(binary.NativeEndian.Uint32(event[16:20]))) // file descriptor de evento recebido q faz referencia à tentiva de acesso ao ficheiro
			pid := int(int32(binary.NativeEndian.Uint32(event[20:24])))

			if eventLen < metadataSize||eventLen > n-offset {
				log.Fatal("Invalid fanotify event")
			}

			offset += eventLen

			if eventFD < 0 {
				logger.Println("Event without file descriptor")
				continue
			}

			// Linux fanotify metadata version.
			if version != 3 {
				_ = answer(fanFD, eventFD, false)
				_ = unix.Close(eventFD)
				log.Fatal("Unsupported fanotify metadata version")
			}

			p := getProcess(pid)

			if isAllowed(p.Path, cfg.Whitelist) {
				logger.Printf("ALLOW PID=%d PPID=%s NAME=%s PATH=%s", p.PID, p.PPID, p.Name, p.Path)

				// permite o acesso ao programa da whitelist
				if err := answer(fanFD, eventFD, true); err != nil {
					log.Println("Allow response:", err)
				}

				_ = unix.Close(eventFD)
				continue
			}

			logger.Printf("BLOCKED ACCESS REQUEST PID=%d PPID=%s NAME=%s PATH=%s", p.PID, p.PPID, p.Name, p.Path,)

			allow := false

			if cfg.Mode == "interactive" {
			    fmt.Println("--------------------------------")
			    fmt.Println("BLOCKED ACCESS REQUEST")
			    fmt.Printf("PID:  %d\n", p.PID)
			    fmt.Printf("PPID: %s\n", p.PPID)
			    fmt.Printf("Name: %s\n", p.Name)
			    fmt.Printf("Path: %s\n", p.Path)
			    fmt.Println("--------------------------------")
			    fmt.Print("Allow access? [y/N]: ")

			    input, readErr := reader.ReadString('\n')

			    allow = readErr == nil && strings.EqualFold(strings.TrimSpace(input), "y")
			}

			if allow {
		    	logger.Printf("MANUAL ALLOW PID=%d NAME=%s PATH=%s", p.PID, p.Name, p.Path)
			} else {
		    	logger.Printf("DENY PID=%d NAME=%s PATH=%s MODE=%s", p.PID, p.Name, p.Path, cfg.Mode)
			}

			// bloqueia ou permite o acesso conforme o valor de allow
			if err := answer(fanFD, eventFD, allow); err != nil {
		    	log.Println("Permission response:", err)
			}

			if !allow {
				notifyBlocked(p, cfg.Notifications)
			}

			_ = unix.Close(eventFD) // liberta o descritor associado ao evento.
		}
	}
}
