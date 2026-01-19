/*
 * blkverify.c -- Verify the part (or whole) of the block device.
 *
 * This program uses BLKVERIFY ioctl to verify part or the whole block
 * device if the device supports it. You can specify range (start and
 * length) to be verified, or simply verify the whole device.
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

#ifndef BLKVERIFY
#define BLKVERIFY _IO(0x12,143)
#endif

enum {
	ACT_VERIFY = 0,	/* default */
};

static void print_stats(int act, char *path, uint64_t stats[], uint64_t total_verified, uint64_t total_size, int show_progress)
{
	switch (act) {
	case ACT_VERIFY:
		if (show_progress && total_size > 0) {
			double percent = (double)total_verified * 100.0 / (double)total_size;
			printf(_("%s: Verified %" PRIu64 " / %" PRIu64 " bytes (%.2f%%)\r"),
				path, total_verified, total_size, percent);
			fflush(stdout);
		} else {
			printf(_("%s: Verified %" PRIu64 " bytes from the offset %" PRIu64"\n"),
				path, stats[1], stats[0]);
		}
		break;
	}
}

static void __attribute__((__noreturn__)) usage(void)
{
	FILE *out = stdout;

	fputs(USAGE_HEADER, out);
	fprintf(out,
	      _(" %s [options] <device>\n"), program_invocation_short_name);

	fputs(USAGE_SEPARATOR, out);
	fputs(_("Verify the content of sectors on a device.\n"), out);

	fputs(USAGE_OPTIONS, out);
	fputs(_(" -o, --offset <num>  offset in bytes to verify from\n"), out);
	fputs(_(" -l, --length <num>  length of bytes to verify from the offset\n"), out);
	fputs(_(" -p, --step <num>    size of the verify iterations within the offset\n"), out);
	fputs(_(" -P, --progress      show progress with percentage completed\n"), out);
	fputs(_(" -v, --verbose       print aligned length and offset\n"), out);

	fputs(USAGE_SEPARATOR, out);
	printf(USAGE_HELP_OPTIONS(21));

	fputs(USAGE_ARGUMENTS, out);
	printf(USAGE_ARG_SIZE(_("<num>")));

	printf(USAGE_MAN_TAIL("blkverify(8)"));
	exit(EXIT_SUCCESS);
}

int main(int argc, char **argv)
{
	char *path;
	int c, fd, verbose = 0, progress = 0, secsize;
	uint64_t end, blksize, step, range[2], stats[2], total_size, total_verified;
	struct stat sb;
	struct timeval now = { 0 }, last = { 0 };
	int act = ACT_VERIFY;

	static const struct option longopts[] = {
	    { "help",      no_argument,       NULL, 'h' },
	    { "version",   no_argument,       NULL, 'V' },
	    { "offset",    required_argument, NULL, 'o' },
	    { "length",    required_argument, NULL, 'l' },
	    { "step",      required_argument, NULL, 'p' },
	    { "progress",  no_argument,       NULL, 'P' },
	    { "verbose",   no_argument,       NULL, 'v' },
	    { NULL, 0, NULL, 0 }
	};

	setlocale(LC_ALL, "");
	bindtextdomain(PACKAGE, LOCALEDIR);
	textdomain(PACKAGE);
	close_stdout_atexit();

	range[0] = 0;
	range[1] = ULLONG_MAX;
	step = 0;

	while ((c = getopt_long(argc, argv, "hVvPo:l:p:", longopts, NULL)) != -1) {
		switch(c) {
		case 'l':
			range[1] = strtosize_or_err(optarg,
					_("failed to parse length"));
			break;
		case 'o':
			range[0] = strtosize_or_err(optarg,
					_("failed to parse offset"));
			break;
		case 'p':
			step = strtosize_or_err(optarg,
					_("failed to parse step"));
			break;
		case 'P':
			progress = 1;
			break;
		case 'v':
			verbose = 1;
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
		errx(EXIT_FAILURE, _("no device specified"));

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
	if (!S_ISBLK(sb.st_mode))
		errx(EXIT_FAILURE, _("%s: not a block device"), path);

	if (ioctl(fd, BLKGETSIZE64, &blksize))
		err(EXIT_FAILURE, _("%s: BLKGETSIZE64 ioctl failed"), path);
	if (ioctl(fd, BLKSSZGET, &secsize))
		err(EXIT_FAILURE, _("%s: BLKSSZGET ioctl failed"), path);

	/* check offset alignment to the sector size */
	if (range[0] % secsize)
		errx(EXIT_FAILURE, _("%s: offset %" PRIu64 " is not aligned "
			 "to sector size %i"), path, range[0], secsize);

	/* is the range end behind the end of the device ?*/
	if (range[0] >= blksize)
		errx(EXIT_FAILURE, _("%s: offset %" PRIu64 " is at or beyond device size %" PRIu64),
			path, range[0], blksize);

	/* validate user-provided length (if explicitly specified) */
	if (range[1] != ULLONG_MAX) {
		uint64_t requested_end;

		/* reject zero-length requests */
		if (range[1] == 0)
			errx(EXIT_FAILURE, _("%s: length must be greater than zero"), path);

		/* check length alignment to the sector size */
		if (range[1] % secsize)
			errx(EXIT_FAILURE, _("%s: length %" PRIu64 " is not aligned "
				 "to sector size %i"), path, range[1], secsize);

		/* detect overflow in addition */
		if (range[1] > ULLONG_MAX - range[0])
			errx(EXIT_FAILURE, _("%s: offset + length would overflow"), path);

		requested_end = range[0] + range[1];

		/* check if range extends beyond device */
		if (requested_end > blksize)
			errx(EXIT_FAILURE,
				_("%s: range [%" PRIu64 ", %" PRIu64 ") extends beyond device size %" PRIu64),
				path, range[0], requested_end, blksize);
	}

	/* calculate effective end (already validated to be within device) */
	if (range[1] == ULLONG_MAX)
		end = blksize;  /* verify to end of device */
	else
		end = range[0] + range[1];  /* use specified range */

	/* validate step size (if specified) */
	if (step > 0 && step % secsize)
		errx(EXIT_FAILURE, _("%s: step %" PRIu64 " is not aligned "
			 "to sector size %i"), path, step, secsize);

	range[1] = (step > 0) ? step : end - range[0];

	stats[0] = range[0], stats[1] = 0;
	total_size = end - stats[0];  /* total bytes to verify */
	total_verified = 0;  /* cumulative bytes verified */
	gettime_monotonic(&last);

	for (/* nothing */; range[0] < end; range[0] += range[1]) {
		if (range[0] + range[1] > end)
			range[1] = end - range[0];

		switch (act) {
		case ACT_VERIFY:
			if (ioctl(fd, BLKVERIFY, &range))
				err(EXIT_FAILURE, _("%s: BLKVERIFY ioctl failed"), path);
			break;
		}

		stats[1] += range[1];
		total_verified += range[1];

		/* reporting progress at most once per second */
		if ((verbose || progress) && step) {
			gettime_monotonic(&now);
			if (now.tv_sec > last.tv_sec &&
			    (now.tv_usec >= last.tv_usec || now.tv_sec > last.tv_sec + 1)) {
				print_stats(act, path, stats, total_verified, total_size, progress);
				stats[0] += stats[1], stats[1] = 0;
				last = now;
			}
		}
	}

	if ((verbose || progress) && stats[1])
		print_stats(act, path, stats, total_verified, total_size, progress);

	/* Print final newline if we were showing progress */
	if (progress)
		printf("\n");

	close(fd);
	return EXIT_SUCCESS;
}
