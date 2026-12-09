package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// stdin is shared so buffered reads do not lose data between prompts.
var stdin = bufio.NewReader(os.Stdin)

func isTerminal(fd uintptr) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return e == 0
}

// readSecret reads a line without echo when stdin is a terminal.
func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := os.Stdin.Fd()
	var old syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&old))); e == 0 {
		noEcho := old
		noEcho.Lflag &^= syscall.ECHO
		noEcho.Lflag |= syscall.ICANON | syscall.ECHONL
		syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&noEcho)))
		defer syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&old)))
	}
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no input")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readLine reads a visible line with a default.
func readLine(prompt, def string) string {
	if def != "" {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(os.Stderr, "%s: ", prompt)
	}
	line, _ := stdin.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

// secretFromEnvOrPrompt returns $env if set, otherwise prompts (twice if confirm).
func secretFromEnvOrPrompt(env, prompt string, confirm bool) (string, error) {
	if v := os.Getenv(env); v != "" {
		return v, nil
	}
	if !isTerminal(os.Stdin.Fd()) {
		return "", fmt.Errorf("%s is not set and stdin is not a terminal", env)
	}
	for {
		a, err := readSecret(prompt + ": ")
		if err != nil {
			return "", err
		}
		if !confirm {
			return a, nil
		}
		b, err := readSecret("Repeat: ")
		if err != nil {
			return "", err
		}
		if a == b {
			return a, nil
		}
		fmt.Fprintln(os.Stderr, "The entries do not match, try again.")
	}
}
