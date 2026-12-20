// Package catalog embeds the selected normative Bluesky record lexicons used
// by Haven's supported social profile. No schema is fetched on a write.
package catalog

import (
	"embed"
	"fmt"
	"io/fs"
	"strings"

	"go.lumeweb.com/hearth/validation/lexicon"
)

//go:embed schemas
var socialSchemas embed.FS

func Social() (*lexicon.Validator, error) {
	var files [][]byte
	err := fs.WalkDir(socialSchemas, "schemas", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".json") {
			return fmt.Errorf("unexpected catalog entry %q", path)
		}
		data, err := socialSchemas.ReadFile(path)
		if err != nil {
			return err
		}
		files = append(files, data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) != 22 {
		return nil, fmt.Errorf("expected 22 social schemas, got %d", len(files))
	}
	return lexicon.New(files...)
}
