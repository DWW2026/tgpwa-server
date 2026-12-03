// SPDX-License-Identifier: AGPL-3.0-only

package sshx

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"

	"github.com/pkg/sftp"
)

// UploadFile загружает локальный файл на VPS по SFTP и выставляет права.
func (c *Client) UploadFile(ctx context.Context, local, remote string, mode os.FileMode) error {
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	file, err := os.Open(local)
	if err != nil {
		return fmt.Errorf("sshx: открытие %s: %w", local, err)
	}
	defer file.Close()
	return c.UploadReader(ctx, file, remote, mode)
}

// UploadBytes загружает содержимое в память на VPS по SFTP.
func (c *Client) UploadBytes(ctx context.Context, data []byte, remote string, mode os.FileMode) error {
	return c.upload(ctx, &byteReader{data: data}, remote, mode)
}

// UploadReader загружает поток на VPS по SFTP.
func (c *Client) UploadReader(ctx context.Context, reader io.Reader, remote string, mode os.FileMode) error {
	return c.upload(ctx, reader, remote, mode)
}

func (c *Client) upload(ctx context.Context, reader io.Reader, remote string, mode os.FileMode) error {
	client, err := sftp.NewClient(c.client)
	if err != nil {
		return fmt.Errorf("sshx: SFTP: %w", err)
	}
	defer client.Close()

	if dir := path.Dir(remote); dir != "" && dir != "." && dir != "/" {
		if err := client.MkdirAll(dir); err != nil {
			return fmt.Errorf("sshx: создание каталога %s: %w", dir, err)
		}
	}

	file, err := client.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("sshx: открытие %s: %w", remote, err)
	}
	defer file.Close()

	if err := copyWithContext(ctx, file, reader); err != nil {
		return fmt.Errorf("sshx: загрузка %s: %w", remote, err)
	}
	if err := file.Chmod(mode); err != nil {
		return fmt.Errorf("sshx: chmod %s: %w", remote, err)
	}
	return nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) error {
	if ctx == nil {
		_, err := io.Copy(dst, src)
		return err
	}
	buf := make([]byte, 64*1024)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type byteReader struct {
	data []byte
	pos  int
}

func (r *byteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}
