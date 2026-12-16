// updater.c - Standalone Native Recovery Installer & ZIP64 Stream Unsparser
// Target: Sony Xperia XZ2 Compact (xz2c / sdm845)
// Freestanding static Linux AArch64 executable; immune to Busybox/Toybox unzip ZIP64 bugs.

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef long int64_t;

#define NULL ((void *)0)

#define __NR_ioctl 29
#define __NR_umount2 39
#define __NR_openat 56
#define __NR_close 57
#define __NR_lseek 62
#define __NR_read 63
#define __NR_write 64
#define __NR_sync 81
#define __NR_fsync 82
#define __NR_sync_file_range 84
#define __NR_exit 93
#define __NR_mmap 222
#define __NR_fadvise64 223

#define AT_FDCWD -100
#define O_RDONLY 00
#define O_WRONLY 01
#define O_RDWR 02
#define O_SYNC 04010000

#define SEEK_SET 0
#define SEEK_CUR 1

#define POSIX_FADV_SEQUENTIAL 2
#define POSIX_FADV_DONTNEED 4
#define SYNC_FILE_RANGE_WRITE 2

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANON 0x20

#define MNT_FORCE 2
#define BLKROSET 0x125d
#define BLKGETSIZE64 0x80081272
#define BLKDISCARD 0x1277

#define ZIP_LOCAL_MAGIC 0x04034b50
#define SPARSE_HEADER_MAGIC 0xed26ff3a
#define CHUNK_TYPE_RAW 0xcac1
#define CHUNK_TYPE_FILL 0xcac2
#define CHUNK_TYPE_DONT_CARE 0xcac3
#define CHUNK_TYPE_CRC32 0xcac4

struct zip_local_header {
  uint32_t signature;
  uint16_t version_needed;
  uint16_t flags;
  uint16_t compression_method;
  uint16_t last_mod_time;
  uint16_t last_mod_date;
  uint32_t crc32;
  uint32_t compressed_size;
  uint32_t uncompressed_size;
  uint16_t filename_length;
  uint16_t extra_field_length;
} __attribute__((packed));

struct sparse_header {
  uint32_t magic;
  uint16_t major_version;
  uint16_t minor_version;
  uint16_t file_hdr_sz;
  uint16_t chunk_hdr_sz;
  uint32_t blk_sz;
  uint32_t total_blks;
  uint32_t total_chunks;
  uint32_t image_checksum;
} __attribute__((packed));

struct chunk_header {
  uint16_t chunk_type;
  uint16_t reserved1;
  uint32_t chunk_sz;
  uint32_t total_sz;
} __attribute__((packed));

static inline long sys_syscall0(long n) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0");
  __asm__ __volatile__("svc #0" : "=r"(x0) : "r"(x8) : "memory");
  return x0;
}

static inline long sys_syscall1(long n, long a1) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a1;
  __asm__ __volatile__("svc #0" : "=r"(x0) : "r"(x8), "0"(x0) : "memory");
  return x0;
}

static inline long sys_syscall2(long n, long a1, long a2) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a1;
  register long x1 __asm__("x1") = a2;
  __asm__ __volatile__("svc #0" : "=r"(x0) : "r"(x8), "0"(x0), "r"(x1) : "memory");
  return x0;
}

static inline long sys_syscall3(long n, long a1, long a2, long a3) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a1;
  register long x1 __asm__("x1") = a2;
  register long x2 __asm__("x2") = a3;
  __asm__ __volatile__("svc #0" : "=r"(x0) : "r"(x8), "0"(x0), "r"(x1), "r"(x2) : "memory");
  return x0;
}

static inline long sys_syscall4(long n, long a1, long a2, long a3, long a4) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a1;
  register long x1 __asm__("x1") = a2;
  register long x2 __asm__("x2") = a3;
  register long x3 __asm__("x3") = a4;
  __asm__ __volatile__("svc #0" : "=r"(x0) : "r"(x8), "0"(x0), "r"(x1), "r"(x2), "r"(x3) : "memory");
  return x0;
}

static inline long sys_syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a1;
  register long x1 __asm__("x1") = a2;
  register long x2 __asm__("x2") = a3;
  register long x3 __asm__("x3") = a4;
  register long x4 __asm__("x4") = a5;
  register long x5 __asm__("x5") = a6;
  __asm__ __volatile__("svc #0"
                       : "=r"(x0)
                       : "r"(x8), "0"(x0), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                       : "memory");
  return x0;
}

static uint64_t str_len(const char *s) {
  uint64_t len = 0;
  while (s && s[len])
    len++;
  return len;
}

static int str_eq(const char *a, const char *b) {
  while (*a && *b) {
    if (*a != *b)
      return 0;
    a++;
    b++;
  }
  return (*a == *b);
}

static int parse_int(const char *s) {
  int v = 0;
  while (s && *s >= '0' && *s <= '9') {
    v = v * 10 + (*s - '0');
    s++;
  }
  return v;
}

static int g_pipe_fd = 1;

static void ui_print(const char *msg) {
  if (g_pipe_fd < 0)
    return;
  sys_syscall3(__NR_write, g_pipe_fd, (long)"ui_print ", 9);
  sys_syscall3(__NR_write, g_pipe_fd, (long)msg, str_len(msg));
  sys_syscall3(__NR_write, g_pipe_fd, (long)"\nui_print\n", 10);
}

static void set_progress(int percent) {
  if (g_pipe_fd < 0)
    return;
  char buf[20];
  buf[0] = 's'; buf[1] = 'e'; buf[2] = 't'; buf[3] = '_';
  buf[4] = 'p'; buf[5] = 'r'; buf[6] = 'o'; buf[7] = 'g';
  buf[8] = 'r'; buf[9] = 'e'; buf[10] = 's'; buf[11] = 's';
  buf[12] = ' '; buf[13] = '0'; buf[14] = '.';
  int p = percent < 0 ? 0 : (percent > 99 ? 99 : percent);
  buf[15] = '0' + (p / 10);
  buf[16] = '0' + (p % 10);
  buf[17] = '\n';
  buf[18] = '\0';
  sys_syscall3(__NR_write, g_pipe_fd, (long)buf, 18);
}

static int read_exact(int fd, void *b, uint64_t count) {
  uint64_t total = 0;
  while (total < count) {
    long n = sys_syscall3(__NR_read, fd, (long)((char *)b + total), count - total);
    if (n <= 0)
      return (total == 0) ? 0 : -1;
    total += n;
  }
  return 1;
}

static int write_exact(int fd, const void *b, uint64_t count) {
  uint64_t total = 0;
  while (total < count) {
    long n = sys_syscall3(__NR_write, fd, (long)((const char *)b + total), count - total);
    if (n <= 0)
      return -1;
    total += n;
  }
  return 0;
}

#define BUF_SIZE (16 * 1024 * 1024)
#define FLUSH_INTERVAL (64ULL * 1024 * 1024)
static uint8_t *g_buf = NULL;

static int stream_copy(int in_fd, int out_fd, uint64_t count, int64_t zip_start_off) {
  if (count == 0)
    return -1;
  uint64_t remaining = count;
  uint64_t written_since_flush = 0;
  int64_t out_flush_off = 0;
  int64_t zip_flush_off = zip_start_off;
  while (remaining > 0) {
    uint64_t to_read = remaining < BUF_SIZE ? remaining : BUF_SIZE;
    if (read_exact(in_fd, g_buf, to_read) != 1)
      return -1;
    if (write_exact(out_fd, g_buf, to_read) != 0)
      return -2;
    remaining -= to_read;
    written_since_flush += to_read;
    if (written_since_flush >= FLUSH_INTERVAL) {
      sys_syscall4(__NR_sync_file_range, out_fd, out_flush_off, (long)written_since_flush, SYNC_FILE_RANGE_WRITE);
      sys_syscall4(__NR_fadvise64, in_fd, zip_flush_off, (long)written_since_flush, POSIX_FADV_DONTNEED);
      out_flush_off += (int64_t)written_since_flush;
      zip_flush_off += (int64_t)written_since_flush;
      written_since_flush = 0;
    }
  }
  return 0;
}

static int stream_unsparse(int in_fd, int out_fd, uint64_t payload_size, int64_t zip_start_off, int discarded, int base_progress, int progress_span) {
  if (payload_size < sizeof(struct sparse_header))
    return -1;

  struct sparse_header sh;
  if (read_exact(in_fd, &sh, sizeof(sh)) != 1)
    return -1;

  if (sh.magic != SPARSE_HEADER_MAGIC) {
    if (write_exact(out_fd, &sh, sizeof(sh)) != 0)
      return -2;
    if (payload_size > sizeof(sh))
      return stream_copy(in_fd, out_fd, payload_size - sizeof(sh), zip_start_off + (int64_t)sizeof(sh));
    return 0;
  }

  if (sh.total_chunks == 0 || sh.blk_sz == 0)
    return -1;

  if (sh.file_hdr_sz > sizeof(sh)) {
    uint64_t extra = sh.file_hdr_sz - sizeof(sh);
    while (extra > 0) {
      uint64_t to_read = extra < BUF_SIZE ? extra : BUF_SIZE;
      if (read_exact(in_fd, g_buf, to_read) != 1)
        return -1;
      extra -= to_read;
    }
  }

  int64_t out_off = 0;
  int64_t out_flush_off = 0;
  uint64_t written_since_flush = 0;
  int64_t zip_flush_off = zip_start_off + (int64_t)sh.file_hdr_sz;
  uint64_t zip_since_advise = 0;

  for (uint32_t c = 0; c < sh.total_chunks; c++) {
    struct chunk_header ch;
    if (read_exact(in_fd, &ch, sizeof(ch)) != 1)
      return -2;
    zip_since_advise += sizeof(ch);

    uint64_t byte_count = (uint64_t)ch.chunk_sz * sh.blk_sz;

    if (ch.chunk_type == CHUNK_TYPE_RAW) {
      uint64_t remaining = byte_count;
      while (remaining > 0) {
        uint64_t to_read = remaining < BUF_SIZE ? remaining : BUF_SIZE;
        if (read_exact(in_fd, g_buf, to_read) != 1)
          return -2;
        if (write_exact(out_fd, g_buf, to_read) != 0)
          return -3;
        remaining -= to_read;
        out_off += (int64_t)to_read;
        written_since_flush += to_read;
        zip_since_advise += to_read;
      }
    } else if (ch.chunk_type == CHUNK_TYPE_FILL) {
      uint32_t fill_val = 0;
      if (read_exact(in_fd, &fill_val, 4) != 1)
        return -2;
      zip_since_advise += 4;
      if (fill_val == 0 && discarded) {
        if (sys_syscall3(__NR_lseek, out_fd, (long)byte_count, SEEK_CUR) < 0)
          return -5;
        out_off += (int64_t)byte_count;
        out_flush_off = out_off;
        written_since_flush = 0;
      } else {
        uint32_t *p = (uint32_t *)g_buf;
        uint64_t fill_words = BUF_SIZE / 4;
        for (uint64_t i = 0; i < fill_words; i++)
          p[i] = fill_val;
        uint64_t remaining = byte_count;
        while (remaining > 0) {
          uint64_t to_write = remaining < BUF_SIZE ? remaining : BUF_SIZE;
          if (write_exact(out_fd, g_buf, to_write) != 0)
            return -4;
          remaining -= to_write;
          out_off += (int64_t)to_write;
          written_since_flush += to_write;
        }
      }
    } else if (ch.chunk_type == CHUNK_TYPE_DONT_CARE) {
      if (sys_syscall3(__NR_lseek, out_fd, (long)byte_count, SEEK_CUR) < 0)
        return -5;
      out_off += (int64_t)byte_count;
      out_flush_off = out_off;
      written_since_flush = 0;
      if (ch.total_sz > sizeof(ch)) {
        uint64_t extra = ch.total_sz - sizeof(ch);
        zip_since_advise += extra;
        while (extra > 0) {
          uint64_t to_read = extra < BUF_SIZE ? extra : BUF_SIZE;
          if (read_exact(in_fd, g_buf, to_read) != 1)
            return -2;
          extra -= to_read;
        }
      }
    } else if (ch.chunk_type == CHUNK_TYPE_CRC32) {
      uint32_t crc = 0;
      if (read_exact(in_fd, &crc, 4) != 1)
        return -2;
      zip_since_advise += 4;
    }

    if (written_since_flush >= FLUSH_INTERVAL) {
      sys_syscall4(__NR_sync_file_range, out_fd, out_flush_off, (long)written_since_flush, SYNC_FILE_RANGE_WRITE);
      out_flush_off = out_off;
      written_since_flush = 0;
    }
    if (zip_since_advise >= FLUSH_INTERVAL) {
      sys_syscall4(__NR_fadvise64, in_fd, zip_flush_off, (long)zip_since_advise, POSIX_FADV_DONTNEED);
      zip_flush_off += (int64_t)zip_since_advise;
      zip_since_advise = 0;
    }

    if ((c & 15) == 0 || c + 1 == sh.total_chunks) {
      int pct = base_progress + (int)(((uint64_t)(c + 1) * progress_span) / sh.total_chunks);
      set_progress(pct);
    }
  }
  return 0;
}

static char g_boot_a[64] = "/dev/block/bootdevice/by-name/boot_a";
static char g_boot_b[64] = "/dev/block/bootdevice/by-name/boot_b";
static char g_boot_a2[64] = "/dev/block/by-name/boot_a";
static char g_boot_b2[64] = "/dev/block/by-name/boot_b";
static const char *boot_paths_a[] = {g_boot_a, g_boot_a2, "/dev/block/bootdevice/by-name/boot", "/dev/block/by-name/boot", NULL};
static const char *boot_paths_b[] = {g_boot_b, g_boot_b2, "/dev/block/bootdevice/by-name/boot", "/dev/block/by-name/boot", NULL};

static char g_ven_a[64] = "/dev/block/bootdevice/by-name/vendor_a";
static char g_ven_b[64] = "/dev/block/bootdevice/by-name/vendor_b";
static char g_ven_a2[64] = "/dev/block/by-name/vendor_a";
static char g_ven_b2[64] = "/dev/block/by-name/vendor_b";
static const char *vendor_paths_a[] = {g_ven_a, g_ven_a2, "/dev/block/bootdevice/by-name/vendor", "/dev/block/by-name/vendor", NULL};
static const char *vendor_paths_b[] = {g_ven_b, g_ven_b2, "/dev/block/bootdevice/by-name/vendor", "/dev/block/by-name/vendor", NULL};

static char g_sys_a[64] = "/dev/block/bootdevice/by-name/system_a";
static char g_sys_b[64] = "/dev/block/bootdevice/by-name/system_b";
static char g_sys_a2[64] = "/dev/block/by-name/system_a";
static char g_sys_b2[64] = "/dev/block/by-name/system_b";
static const char *system_paths_a[] = {g_sys_a, g_sys_a2, "/dev/block/bootdevice/by-name/system", "/dev/block/by-name/system", NULL};
static const char *system_paths_b[] = {g_sys_b, g_sys_b2, "/dev/block/bootdevice/by-name/system", "/dev/block/by-name/system", NULL};

static int detect_slot_b(void) {
  long fd = sys_syscall4(__NR_openat, AT_FDCWD, (long)"/proc/cmdline", O_RDONLY, 0);
  if (fd < 0)
    return 0;
  char buf[4096];
  long n = sys_syscall3(__NR_read, fd, (long)buf, sizeof(buf) - 1);
  sys_syscall1(__NR_close, fd);
  if (n <= 0)
    return 0;
  buf[n] = '\0';
  const char *needle = "androidboot.slot_suffix=_b";
  for (long i = 0; buf[i]; i++) {
    int j = 0;
    while (needle[j] && buf[i + j] == needle[j])
      j++;
    if (!needle[j])
      return 1;
  }
  return 0;
}

static const char *find_device(const char **candidates) {
  for (int i = 0; candidates[i]; i++) {
    long fd = sys_syscall4(__NR_openat, AT_FDCWD, (long)candidates[i], O_RDWR, 0);
    if (fd >= 0) {
      sys_syscall1(__NR_close, fd);
      return candidates[i];
    }
    fd = sys_syscall4(__NR_openat, AT_FDCWD, (long)candidates[i], O_WRONLY, 0);
    if (fd >= 0) {
      sys_syscall1(__NR_close, fd);
      return candidates[i];
    }
  }
  return NULL;
}

static int flash_partition(int zip_fd, int64_t offset, uint64_t size, const char *dev_path, int is_sparse_capable, int p_base, int p_span) {
  long out_fd = sys_syscall4(__NR_openat, AT_FDCWD, (long)dev_path, O_RDWR, 0);
  if (out_fd < 0)
    out_fd = sys_syscall4(__NR_openat, AT_FDCWD, (long)dev_path, O_WRONLY, 0);
  if (out_fd < 0)
    return -1;

  int rw = 0;
  sys_syscall3(__NR_ioctl, out_fd, BLKROSET, (long)&rw);

  int discarded = 0;
  if (is_sparse_capable) {
    uint64_t dev_sz = 0;
    if (sys_syscall3(__NR_ioctl, out_fd, BLKGETSIZE64, (long)&dev_sz) == 0 && dev_sz > 0) {
      uint64_t range[2] = {0, dev_sz};
      if (sys_syscall3(__NR_ioctl, out_fd, BLKDISCARD, (long)range) == 0)
        discarded = 1;
    }
  }

  sys_syscall3(__NR_lseek, zip_fd, offset, SEEK_SET);

  int ret = is_sparse_capable
                ? stream_unsparse(zip_fd, (int)out_fd, size, offset, discarded, p_base, p_span)
                : stream_copy(zip_fd, (int)out_fd, size, offset);

  sys_syscall1(__NR_fsync, out_fd);
  sys_syscall1(__NR_close, out_fd);
  return ret;
}

void main_app(int argc, char **argv) {
  if (argc >= 3) {
    g_pipe_fd = parse_int(argv[2]);
    if (g_pipe_fd <= 0)
      g_pipe_fd = 1;
  }
  const char *zip_path = (argc >= 4) ? argv[3] : (argc >= 2 ? argv[1] : NULL);

  ui_print(" ");
  ui_print("==================================================");
  ui_print(" ColorOS 17 for Sony Xperia XZ2 Compact (xz2c)");
  ui_print(" Native ZIP64 Streaming Installer (A/B)");
  ui_print("==================================================");

  if (!zip_path) {
    ui_print("[-] ERROR: No ZIP package path provided.");
    sys_syscall1(__NR_exit, 1);
  }

  g_buf = (uint8_t *)sys_syscall6(__NR_mmap, 0, BUF_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if ((long)g_buf < 0) {
    ui_print("[-] ERROR: Failed to allocate 16MB streaming buffer.");
    sys_syscall1(__NR_exit, 1);
  }

  int is_slot_b = detect_slot_b();
  ui_print(is_slot_b ? "[*] Detected active slot: _b" : "[*] Detected active slot: _a");
  const char *boot_dev = find_device(is_slot_b ? boot_paths_b : boot_paths_a);
  const char *vendor_dev = find_device(is_slot_b ? vendor_paths_b : vendor_paths_a);
  const char *system_dev = find_device(is_slot_b ? system_paths_b : system_paths_a);

  if (!boot_dev || !vendor_dev || !system_dev) {
    ui_print("[-] ERROR: Target block devices (boot/vendor/system) not found!");
    sys_syscall1(__NR_exit, 1);
  }

  sys_syscall2(__NR_umount2, (long)"/system", MNT_FORCE);
  sys_syscall2(__NR_umount2, (long)"/system_root", MNT_FORCE);
  sys_syscall2(__NR_umount2, (long)"/vendor", MNT_FORCE);

  long zip_fd = sys_syscall4(__NR_openat, AT_FDCWD, (long)zip_path, O_RDONLY, 0);
  if (zip_fd < 0) {
    ui_print("[-] ERROR: Unable to open ZIP package!");
    sys_syscall1(__NR_exit, 1);
  }
  sys_syscall4(__NR_fadvise64, zip_fd, 0, 0, POSIX_FADV_SEQUENTIAL);

  int64_t boot_off = -1, vendor_off = -1, system_off = -1;
  uint64_t boot_sz = 0, vendor_sz = 0, system_sz = 0;

  int64_t cur_offset = 0;
  while (1) {
    if (sys_syscall3(__NR_lseek, zip_fd, cur_offset, SEEK_SET) < 0)
      break;
    struct zip_local_header lhdr;
    if (read_exact((int)zip_fd, &lhdr, sizeof(lhdr)) != 1)
      break;
    if (lhdr.signature != ZIP_LOCAL_MAGIC)
      break;

    char fname[128];
    uint16_t nlen = lhdr.filename_length < 127 ? lhdr.filename_length : 127;
    if (read_exact((int)zip_fd, fname, nlen) != 1)
      break;
    fname[nlen] = '\0';
    if (lhdr.filename_length > nlen)
      sys_syscall3(__NR_lseek, zip_fd, lhdr.filename_length - nlen, SEEK_CUR);

    uint64_t csz = lhdr.compressed_size;
    if (lhdr.extra_field_length > 0) {
      uint8_t extra[512];
      uint16_t elen = lhdr.extra_field_length < sizeof(extra) ? lhdr.extra_field_length : sizeof(extra);
      if (read_exact((int)zip_fd, extra, elen) != 1)
        break;
      uint16_t epos = 0;
      while (epos + 4 <= elen) {
        uint16_t tag = *(uint16_t *)(extra + epos);
        uint16_t sz = *(uint16_t *)(extra + epos + 2);
        if (tag == 0x0001) {
          uint16_t p = epos + 4;
          if (lhdr.uncompressed_size == 0xFFFFFFFF && p + 8 <= elen)
            p += 8;
          if (lhdr.compressed_size == 0xFFFFFFFF && p + 8 <= elen)
            csz = *(uint64_t *)(extra + p);
          break;
        }
        epos += 4 + sz;
      }
    }

    int64_t payload_off = cur_offset + sizeof(lhdr) + lhdr.filename_length + lhdr.extra_field_length;
    if (str_eq(fname, "boot.img")) {
      boot_off = payload_off;
      boot_sz = csz;
    } else if (str_eq(fname, "vendor.img")) {
      vendor_off = payload_off;
      vendor_sz = csz;
    } else if (str_eq(fname, "system.img")) {
      system_off = payload_off;
      system_sz = csz;
    }

    cur_offset = payload_off + csz;
  }

  if (boot_off < 0 || vendor_off < 0 || system_off < 0 || boot_sz == 0 || vendor_sz == 0 || system_sz == 0) {
    ui_print("[-] ERROR: Missing boot.img, vendor.img, or system.img in ZIP64!");
    sys_syscall1(__NR_close, zip_fd);
    sys_syscall1(__NR_exit, 1);
  }

  ui_print("[*] Flashing boot.img...");
  set_progress(5);
  if (flash_partition((int)zip_fd, boot_off, boot_sz, boot_dev, 0, 5, 5) != 0) {
    ui_print("[-] ERROR: Failed to flash boot.img!");
    sys_syscall1(__NR_close, zip_fd);
    sys_syscall1(__NR_exit, 1);
  }

  ui_print("[*] Streaming vendor.img...");
  set_progress(10);
  if (flash_partition((int)zip_fd, vendor_off, vendor_sz, vendor_dev, 1, 10, 15) != 0) {
    ui_print("[-] ERROR: Failed to flash vendor.img!");
    sys_syscall1(__NR_close, zip_fd);
    sys_syscall1(__NR_exit, 1);
  }

  ui_print("[*] Streaming system.img (ZIP64)...");
  set_progress(25);
  if (flash_partition((int)zip_fd, system_off, system_sz, system_dev, 1, 25, 70) != 0) {
    ui_print("[-] ERROR: Failed to flash system.img!");
    sys_syscall1(__NR_close, zip_fd);
    sys_syscall1(__NR_exit, 1);
  }

  sys_syscall1(__NR_close, zip_fd);
  sys_syscall0(__NR_sync);
  set_progress(100);
  ui_print("[+] Installation complete! Rebooting...");
  sys_syscall1(__NR_exit, 0);
}

void _start(void) {
  long *sp;
  __asm__ __volatile__("mov %0, sp" : "=r"(sp));
  int argc = (int)sp[0];
  char **argv = (char **)&sp[1];
  main_app(argc, argv);
}
