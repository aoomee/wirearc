package service

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// Inspect the downloaded file without executing it. A successful HTTP response
// or a valid compression stream alone does not make a usable executable.
func validateComponent(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	invalid := errors.New("下载的组件不完整或与当前系统架构不匹配")
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return invalid
	}
	size := uint64(info.Size())
	switch runtime.GOOS {
	case "linux":
		f, err := elf.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		arch := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64, "386": elf.EM_386, "arm": elf.EM_ARM, "riscv64": elf.EM_RISCV, "mips": elf.EM_MIPS, "mipsle": elf.EM_MIPS}[runtime.GOARCH]
		if arch == 0 || f.Machine != arch || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) || f.Entry == 0 {
			return invalid
		}
		executable := false
		for _, p := range f.Progs {
			if p.Off > size || p.Filesz > size-p.Off {
				return invalid
			}
			if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Filesz > 0 {
				executable = true
			}
		}
		if !executable {
			return invalid
		}
	case "darwin":
		f, err := macho.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		cpu := map[string]macho.Cpu{"arm64": macho.CpuArm64, "amd64": macho.CpuAmd64}[runtime.GOARCH]
		text := f.Segment("__TEXT")
		if f.Type != macho.TypeExec || (f.Cpu != cpu && !(cpu == macho.CpuArm64 && f.Cpu == macho.CpuAmd64)) || text == nil || text.Filesz == 0 || text.Offset > size || text.Filesz > size-text.Offset {
			return invalid
		}
	case "windows":
		f, err := pe.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		arch := map[string]uint16{"amd64": pe.IMAGE_FILE_MACHINE_AMD64, "386": pe.IMAGE_FILE_MACHINE_I386, "arm64": pe.IMAGE_FILE_MACHINE_ARM64}[runtime.GOARCH]
		if f.Machine != arch || f.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 || f.Section(".text") == nil {
			return invalid
		}
		for _, s := range f.Sections {
			if uint64(s.Offset)+uint64(s.Size) > size {
				return invalid
			}
		}
	default:
		return invalid
	}
	return nil
}

var componentInstallMu sync.Mutex

// Stage in a private directory on the destination filesystem. Keep a rollback
// link until the version write commits. No reader observes a missing binary.
func installComponent(staged, dest, versionKey, version string) error {
	if err := validateComponent(staged); err != nil {
		return fmt.Errorf("组件校验失败: %w", err)
	}
	if err := os.Chmod(staged, 0755); err != nil {
		return err
	}
	componentInstallMu.Lock()
	defer componentInstallMu.Unlock()
	backup := staged + ".previous"
	hadOld := false
	if versionKey != "" {
		if err := os.Link(dest, backup); err == nil {
			hadOld = true
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Rename(staged, dest); err != nil {
		return err
	}
	if versionKey != "" {
		if err := saveConfigValues(map[string]string{versionKey: version}); err != nil {
			if hadOld {
				return errors.Join(err, os.Rename(backup, dest))
			}
			return errors.Join(err, os.Remove(dest))
		}
	}
	return nil
}

func writeComponentFile(path string, r io.Reader) error {
	const maxComponentBytes = 256 << 20
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, maxComponentBytes+1))
	if err == nil && n > maxComponentBytes {
		err = fmt.Errorf("组件文件体积超过限制 (%d bytes)", maxComponentBytes)
	}
	return errors.Join(err, f.Close())
}

// Extract only explicitly expected regular files. Read through gzip EOF to
// verify the trailer even when tar has already reached its end marker.
func stageArchive(src, dir string, zipped bool, wanted map[string]bool) error {
	if zipped {
		z, err := zip.OpenReader(src)
		if err != nil {
			return err
		}
		defer z.Close()
		for _, file := range z.File {
			name := filepath.Base(file.Name)
			if !file.Mode().IsRegular() || !wanted[name] {
				continue
			}
			r, err := file.Open()
			if err != nil {
				return err
			}
			if err = errors.Join(writeComponentFile(filepath.Join(dir, name), r), r.Close()); err != nil {
				return err
			}
		}
		return nil
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.Base(header.Name)
		if header.Typeflag != tar.TypeReg || !wanted[name] {
			continue
		}
		if err := writeComponentFile(filepath.Join(dir, name), tr); err != nil {
			return err
		}
	}
	_, err = io.Copy(io.Discard, gz)
	return err
}
