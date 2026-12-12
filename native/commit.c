#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

// Run only inside a fresh scratch directory. Fail closed even after publication.
int probe_commit(const unsigned char *p, int n, int fault) {
  int dir = open(".", O_RDONLY | O_DIRECTORY);
  if (dir < 0) return 0;
  int fd = openat(dir, "pending", O_WRONLY | O_CREAT | O_EXCL, 0600);
  int ok = 0;
  if (fd < 0) goto done;
  while (n > 0) {
    ssize_t k = write(fd, p, fault == 6 ? 1 : n);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0 || fault == 1) goto cleanup;
    if (fault == 6) _exit(86);
    p += k;
    n -= k;
  }
  if (fault == 7) _exit(87);
  if (fault == 2 || fsync(fd)) goto cleanup;
  int result = close(fd);
  fd = -1;
  if (fault == 8) _exit(88);
  if (result || fault == 3 ||
      renameat2(dir, "pending", dir, "probe.age", RENAME_NOREPLACE)) goto cleanup;
  if (fault == 9) _exit(89);
  ok = fault != 4 && fsync(dir) == 0;
  if (ok && fault == 10) _exit(90);
  goto done;
cleanup:
  if (fd >= 0) close(fd);
  unlinkat(dir, "pending", 0);
done:
  close(dir);
  return ok;
}
