package configfile

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

func ReadConfig(path string, target any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return Decode(file, target)
}

func Decode(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("expected exactly one JSON value")
	}
	return nil
}

// ReplacePrivate writes a private (0600) file atomically via temp file + rename.
func ReplacePrivate(path string, value []byte) error {
	parent := filepath.Dir(path)
	file, err := os.CreateTemp(parent, ".outbox-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	_, err = file.Write(value)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
