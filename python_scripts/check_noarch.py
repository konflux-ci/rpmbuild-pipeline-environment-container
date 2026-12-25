#!/usr/bin/python3
import argparse
import os
# subprocess needed for rpmdiff execution
import subprocess  # nosec B404
import sys


def get_params():
    """Parse command line args"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--results-dir', default='/var/workdir/results',
                        help="Path to results directory")
    args = parser.parse_args()
    return args


def _main():
    params = get_params()
    noarch_files = {}

    for root, dirs, files in os.walk(params.results_dir):
        if 'buildroot_repo' in os.path.normpath(root).split(os.sep):
            continue
        dirs[:] = [directory for directory in dirs if directory != 'buildroot_repo']
        for fname in files:
            if fname.endswith('.noarch.rpm'):
                fpath = os.path.join(root, fname)
                noarch_files.setdefault(fname, []).append(fpath)

    errors = 0
    print(f'Comparing {len(noarch_files.keys())} file(s)')
    for fpaths in noarch_files.values():
        if len(fpaths) < 2:
            continue
        baseline = fpaths[0]
        for fpath in fpaths[1:]:
            print(f'Comparing {baseline} vs. {fpath}', end='\t')
            sys.stdout.flush()
            # rpmdiff is a trusted tool, file paths are from controlled results dir
            results = subprocess.run(  # nosec B603
                ["/usr/bin/rpmdiff", "-i", "S", "5", "T", "N", "--", baseline, fpath],
                capture_output=True,
                check=False
            )
            if results.returncode:
                print('mismatch')
                print(results.stdout.decode())
                errors += 1
            else:
                print('match')

    if errors:
        print(f"{errors} errors found")
        sys.exit(1)
    else:
        print("All noarch rpms matches each other.")

if __name__ == "__main__":
    _main()
