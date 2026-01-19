/*
 * fsverify.c -- Verify the part (or whole) of a file or filesystem.
 *
 * This program uses FS_IOC_VERIFY_RANGE ioctl to verify part or whole file
 * data blocks can be read from storage. You can specify range (start and
 * length) to be verified, or simply verify the whole file.
 */


#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <fcntl.h>
#include <limits.h>
#include <getopt.h>
#include <time.h>

#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <linux/fs.h>

#include "nls.h"
#include "strutils.h"
#include "c.h"
#include "closestream.h"
#include "monotonic.h"

#ifndef FS_IOC_VERIFY_RANGE
/*
 * Structure for FS_IOC_VERIFY_RANGE ioctl.
 * Used to verify that file data blocks can be read from storage media.
 */
struct fsverify_range {
	uint64_t offset;	/* starting offset in bytes */
	uint64_t len;		/* length in bytes, 0 means to EOF */
	uint32_t flags;		/* FSVERIFY_RANGE_* flags */
	uint32_t reserved;	/* must be zero */
};

/* Flags for FS_IOC_VERIFY_RANGE */
#define FSVERIFY_RANGE_NOFALLBACK	(1 << 0)  /* fail if no hw verify */
#define FSVERIFY_RANGE_KILLABLE		(1 << 1)  /* interruptible by signals */

#define FS_IOC_VERIFY_RANGE	_IOW('X', 63, struct fsverify_range)
#endif

enum {
	ACT_VERIFY = 0,	/* default */
};

static void print_stats(int act, char *path, uint64_t stats[])
{
	switch (act) {
	case ACT_VERIFY:
		printf(_("%s: Verified %" PRIu64 " bytes from the offset %" PRIu64"\n"), \
			path, stats[1], stats[0]);
		break;
	}
}

static void __attribute__((__noreturn__)) usage(void)
{
	FILE *out = stdout;

	fputs(USAGE_HEADER, out);
	fprintf(out,
	      _(" %s [options] <mount point | file>\n"), program_invocation_short_name);

	fputs(USAGE_SEPARATOR, out);
	fputs(_("Verify file data blocks on a mounted filesystem.\n"), out);

	fputs(USAGE_OPTIONS, out);
	fputs(_(" -o, --offset <num>     offset in bytes to verify from\n"), out);
	fputs(_(" -l, --length <num>     length of bytes to verify from the offset\n"), out);
	fputs(_(" -p, --step <num>       size of the verify iterations within the offset\n"), out);
	fputs(_(" -P, --progress         show progress information\n"), out);
	fputs(_(" -v, --verbose          print aligned length and offset\n"), out);

	fputs(USAGE_SEPARATOR, out);
	printf(USAGE_HELP_OPTIONS(21));

	fputs(USAGE_ARGUMENTS, out);
	printf(USAGE_ARG_SIZE(_("<num>")));

	printf(USAGE_MAN_TAIL("fsverify(8)"));
	exit(EXIT_SUCCESS);
}

int main(int argc, char **argv)
{
	char *path;
	int c, fd, verbose = 0, progress = 0;
	int ioctl_errno = 0;
	uint64_t end, filesize, step, total_bytes;
	struct stat sb;
	struct timeval now = { 0 }, last = { 0 };
	struct fsverify_range range;
	uint64_t stats[2];
	int act = ACT_VERIFY;

	static const struct option longopts[] = {
	    { "help",      no_argument,       NULL, 'h' },
	    { "version",   no_argument,       NULL, 'V' },
	    { "offset",    required_argument, NULL, 'o' },
	    { "length",    required_argument, NULL, 'l' },
	    { "step",      required_argument, NULL, 'p' },
	    { "verbose",   no_argument,       NULL, 'v' },
	    { "progress",  no_argument,       NULL, 'P' },
	    { NULL, 0, NULL, 0 }
	};

	setlocale(LC_ALL, "");
	bindtextdomain(PACKAGE, LOCALEDIR);
	textdomain(PACKAGE);
	close_stdout_atexit();

	memset(&range, 0, sizeof(range));
	range.offset = 0;
	range.len = 0;  /* 0 means to EOF */
	step = 0;

	while ((c = getopt_long(argc, argv, "hVvo:l:p:P", longopts, NULL)) != -1) {
		switch(c) {
		case 'l':
			range.len = strtosize_or_err(optarg,
					_("failed to parse length"));
			break;
		case 'o':
			range.offset = strtosize_or_err(optarg,
					_("failed to parse offset"));
			break;
		case 'p':
			step = strtosize_or_err(optarg,
					_("failed to parse step"));
			break;
		case 'v':
			verbose = 1;
			break;
		case 'P':
			progress = 1;
			break;

		case 'h':
			usage();
		case 'V':
			print_version(EXIT_SUCCESS);
		default:
			errtryhelp(EXIT_FAILURE);
		}
	}

	if (optind == argc)
		errx(EXIT_FAILURE, _("no mount point or file specified"));

	path = argv[optind++];

	if (optind != argc) {
		warnx(_("unexpected number of arguments"));
		errtryhelp(EXIT_FAILURE);
	}

	fd = open(path, O_RDONLY);
	if (fd < 0)
		err(EXIT_FAILURE, _("cannot open %s"), path);

	if (fstat(fd, &sb) == -1)
		err(EXIT_FAILURE, _("stat of %s failed"), path);

	if (!S_ISREG(sb.st_mode) && !S_ISDIR(sb.st_mode))
		errx(EXIT_FAILURE, _("%s: not a regular file or directory"), path);

	filesize = sb.st_size;

	/* For directories, we verify the directory itself */
	if (S_ISDIR(sb.st_mode))
		filesize = ULLONG_MAX;

	/* check for zero length specified by user */
	if (range.len == 0 && range.offset == 0) {
		/* Default: verify entire file */
		range.len = 0;  /* 0 means to EOF */
		end = filesize;
	} else {
		/* is the range end behind the end of the file? */
		if (range.offset >= filesize && !S_ISDIR(sb.st_mode))
			errx(EXIT_FAILURE, _("%s: offset is greater than file size"), path);

		if (range.len == 0) {
			/* length 0 means to EOF */
			end = filesize;
		} else {
			end = range.offset + range.len;
			/* Check for overflow */
			if (end < range.offset)
				errx(EXIT_FAILURE, _("%s: offset+length overflow"), path);
			/* Clamp to file size for regular files (allow kernel to handle beyond EOF) */
			if (end > filesize && !S_ISDIR(sb.st_mode)) {
				end = filesize;
				range.len = end - range.offset;  /* Adjust length to clamped value */
			}
		}
	}

	stats[0] = range.offset;
	stats[1] = 0;
	total_bytes = (end == ULLONG_MAX) ? 0 : (end - range.offset);
	gettime_monotonic(&last);

	if (step > 0) {
		/* Step mode: verify in chunks */
		struct fsverify_range chunk_range;
		uint64_t current_offset = range.offset;

		while (current_offset < end) {
			memset(&chunk_range, 0, sizeof(chunk_range));
			chunk_range.offset = current_offset;
			chunk_range.len = step;
			chunk_range.flags = range.flags;

			if (current_offset + step > end && end != ULLONG_MAX)
				chunk_range.len = end - current_offset;

			errno = 0;
			if (ioctl(fd, FS_IOC_VERIFY_RANGE, &chunk_range)) {
				ioctl_errno = errno;
				switch (errno) {
				case EBADF:
				case ENOTTY:
				case EOPNOTSUPP:
				case ENOSYS:
					warnx(_("%s: the verify operation is not supported"), path);
					break;
				default:
					warn(_("%s: FS_IOC_VERIFY_RANGE ioctl failed"), path);
					break;
				}
				close(fd);
				return ioctl_errno;
			}

			stats[1] += chunk_range.len;
			current_offset += chunk_range.len;

			/* reporting progress at most once per second */
			if (progress && total_bytes > 0) {
				gettime_monotonic(&now);
				if (now.tv_sec > last.tv_sec &&
				    (now.tv_usec >= last.tv_usec || now.tv_sec > last.tv_sec + 1)) {
					uint64_t verified = stats[1];
					double percent = (double)verified * 100.0 / total_bytes;
					printf(_("\rProgress: %6.2f%% (%" PRIu64 " / %" PRIu64 " bytes)"),
						percent, verified, total_bytes);
					fflush(stdout);
					last = now;
				}
			}

			if (verbose) {
				gettime_monotonic(&now);
				if (now.tv_sec > last.tv_sec &&
				    (now.tv_usec >= last.tv_usec || now.tv_sec > last.tv_sec + 1)) {
					print_stats(act, path, stats);
					stats[0] += stats[1], stats[1] = 0;
					last = now;
				}
			}
		}
	} else {
		/* Single verify operation */
		errno = 0;
		if (ioctl(fd, FS_IOC_VERIFY_RANGE, &range)) {
			ioctl_errno = errno;
			switch (errno) {
			case EBADF:
			case ENOTTY:
			case EOPNOTSUPP:
			case ENOSYS:
				warnx(_("%s: the verify operation is not supported"), path);
				break;
			default:
				warn(_("%s: FS_IOC_VERIFY_RANGE ioctl failed"), path);
				break;
			}
			close(fd);
			return ioctl_errno;
		}
		stats[1] = range.len;
	}

	if (progress && total_bytes > 0) {
		printf(_("\rProgress: 100.00%% (%" PRIu64 " / %" PRIu64 " bytes)\n"),
			total_bytes, total_bytes);
	}
	if (verbose && stats[1])
		print_stats(act, path, stats);

	close(fd);
	return EXIT_SUCCESS;
}
