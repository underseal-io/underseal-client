// Command pack writes a reproducible archive of a folder: entries in byte order, every time stamp set to
// SOURCE_DATE_EPOCH (the release commit's time), no owner names, modes kept as 0755 (executable) or 0644. The same
// folder gives the same bytes on any machine.
//
//	go run ./tools/pack zip <dir> <out.zip>      (the .mcpb is a zip)
//	go run ./tools/pack tgz <dir> <prefix> <out.tar.gz>
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

type entry struct {
	name string // slash path relative to the folder
	dir  bool
	exec bool
	src  string
}

func main() {
	if len(os.Args) < 4 {
		fail(fmt.Errorf("usage: pack zip <dir> <out> | pack tgz <dir> <prefix> <out>"))
	}
	sec, err := strconv.ParseInt(os.Getenv("SOURCE_DATE_EPOCH"), 10, 64)
	if err != nil {
		fail(fmt.Errorf("SOURCE_DATE_EPOCH: %w", err))
	}
	when := time.Unix(sec, 0).UTC()
	es, err := walk(os.Args[2])
	if err != nil {
		fail(err)
	}
	switch os.Args[1] {
	case "zip":
		err = writeZip(os.Args[3], es, when)
	case "tgz":
		if len(os.Args) != 5 {
			fail(fmt.Errorf("usage: pack tgz <dir> <prefix> <out>"))
		}
		err = writeTgz(os.Args[4], os.Args[3], es, when)
	default:
		err = fmt.Errorf("unknown format %q", os.Args[1])
	}
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "pack:", err)
	os.Exit(1)
}

// walk lists the folder (symlinks followed: an archive holds plain files only), sorted by name.
func walk(root string) ([]entry, error) {
	var es []entry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		es = append(es, entry{filepath.ToSlash(rel), fi.IsDir(), fi.Mode().Perm()&0o111 != 0, p})
		return nil
	})
	sort.Slice(es, func(i, j int) bool { return es[i].name < es[j].name })
	return es, err
}

func mode(e entry) fs.FileMode {
	switch {
	case e.dir:
		return fs.ModeDir | 0o755
	case e.exec:
		return 0o755
	}
	return 0o644
}

func writeZip(out string, es []entry, when time.Time) error {
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	w := zip.NewWriter(f)
	for _, e := range es {
		if e.dir { // files only, like the mcpb packer: its unpacker (and Claude Desktop's) fails on a folder entry
			continue
		}
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: when}
		h.SetMode(mode(e))
		dst, err := w.CreateHeader(h)
		if err != nil {
			return err
		}
		if err := copyFile(dst, e.src); err != nil {
			return err
		}
	}
	if err := w.Close(); err != nil {
		return err
	}
	return f.Close()
}

func writeTgz(out, prefix string, es []entry, when time.Time) error {
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	gz.ModTime = when
	w := tar.NewWriter(gz)
	for _, e := range es {
		h := &tar.Header{Name: path.Join(prefix, e.name), Mode: int64(mode(e).Perm()), ModTime: when, Format: tar.FormatPAX,
			Typeflag: tar.TypeReg}
		if e.dir {
			h.Typeflag, h.Name = tar.TypeDir, h.Name+"/"
		} else {
			fi, err := os.Stat(e.src)
			if err != nil {
				return err
			}
			h.Size = fi.Size()
		}
		if err := w.WriteHeader(h); err != nil {
			return err
		}
		if !e.dir {
			if err := copyFile(w, e.src); err != nil {
				return err
			}
		}
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return f.Close()
}

func copyFile(dst io.Writer, src string) error {
	r, err := os.Open(src)
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = io.Copy(dst, r)
	return err
}
