//go:build linux

package osfs

import (
	"os"
	"syscall"
	"time"
)

func statUnix(fi os.FileInfo) (dev uint64, uid uint32, ctime time.Time) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fi.ModTime()
	}
	return uint64(st.Dev), st.Uid, time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
}
