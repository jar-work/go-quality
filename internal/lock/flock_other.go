//go:build !unix

package lock

import "os"

// tryLock does not lock on systems without flock: runs are not serialized there.
func tryLock(*os.File) (bool, error) { return true, nil }

// alive cannot tell without kill(2): assume the holder is running.
func alive(int) bool { return true }
