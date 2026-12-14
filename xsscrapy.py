#!/usr/bin/env python

import argparse
import math
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit
from xsscrapy.scope import validate_http_url

__author__ = 'Dan McInerney'
__license__ = 'BSD'
__version__ = '1.0'
__email__ = 'danhmcinerney@gmail.com'


def get_args():
    parser = argparse.ArgumentParser(
        description="Check an authorized web application for reflected XSS and SQL errors."
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument('-u', '--url',
                              help="Authorized target URL, e.g. https://example.com/")
    target_group.add_argument('-i', '--input-file',
                              help="Text file containing one target URL or hostname per line")
    parser.add_argument('-l', '--login', help="Login name; -l danmcinerney")
    parser.add_argument('-p', '--password', help="Login password")
    parser.add_argument('-c', '--connections', type=int, default=4,
                        help="Maximum simultaneous requests (default: 4)")
    parser.add_argument('-r', '--ratelimit', type=float, default=60,
                        help="Maximum requests per minute (default: 60; 0 disables throttling)")
    parser.add_argument('--basic', help="Use HTTP Basic Auth to login", action="store_true")
    parser.add_argument('-k', '--cookie',
                        help="Cookie pair; --cookie SessionID=abcdef1234567890")
    return parser.parse_args()


def normalize_target(target):
    target = target.strip()
    if '://' not in target:
        target = 'https://' + target
    validate_http_url(target)
    parsed = urlsplit(target)
    path = parsed.path or '/'
    return urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, parsed.fragment))


def load_targets(input_file):
    path = Path(input_file)
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except OSError as exc:
        raise SystemExit(f"Could not read target file '{path}': {exc}") from exc

    targets = []
    seen = set()
    for line_number, line in enumerate(lines, 1):
        target = line.strip()
        if not target or target.startswith('#'):
            continue
        try:
            target = normalize_target(target)
        except ValueError as exc:
            raise SystemExit(
                f"Invalid target on line {line_number} of '{path}': {exc}"
            ) from exc
        if target not in seen:
            targets.append(target)
            seen.add(target)

    if not targets:
        raise SystemExit(f"Target file '{path}' contains no URLs.")
    return targets


def validate_options(args):
    if args.connections < 1:
        raise SystemExit("Connections must be at least 1.")
    if not math.isfinite(args.ratelimit) or args.ratelimit < 0:
        raise SystemExit("Rate limit must be a finite, non-negative number.")
    if args.basic and not args.login:
        raise SystemExit("--basic requires --login.")


def build_child_args(args, target):
    command = [sys.executable, str(Path(__file__).resolve()), '-u', target]
    if args.login is not None:
        command += ['-l', args.login]
    if args.password is not None:
        command += ['-p', args.password]
    if args.basic:
        command.append('--basic')
    if args.cookie is not None:
        command += ['--cookie', args.cookie]
    command += ['-c', str(args.connections), '-r', str(args.ratelimit)]
    return command


def run_batch(args, targets):
    failures = []
    for index, target in enumerate(targets, 1):
        print(f"[{index}/{len(targets)}] Scanning {target}")
        command = build_child_args(args, target)
        environment = os.environ.copy()
        project_dir = str(Path(__file__).resolve().parent)
        environment['SCRAPY_SETTINGS_MODULE'] = 'xsscrapy.settings'
        environment['PYTHONPATH'] = project_dir + os.pathsep + environment.get('PYTHONPATH', '')
        try:
            result = subprocess.run(command, env=environment, check=False)
        except OSError as exc:
            print(f"Could not start scan for {target}: {exc}", file=sys.stderr)
            failures.append(target)
            continue
        if result.returncode:
            failures.append(target)

    if failures:
        print(
            f"Completed batch with {len(failures)} failed target(s): "
            + ', '.join(failures),
            file=sys.stderr,
        )
        return 1
    print(f"Completed batch: {len(targets)} target(s) scanned.")
    return 0


def run_single(args, target):
    try:
        validate_http_url(target)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    from scrapy.cmdline import execute

    try:
        cookie_key = args.cookie.split('=',1)[0] if args.cookie else None
        cookie_value = ''.join(args.cookie.split('=',1)[1:]) if args.cookie else None
        if args.cookie and ('=' not in args.cookie or not cookie_key):
            raise SystemExit("Cookie must be in NAME=VALUE format.")
        delay = 0 if args.ratelimit == 0 else 60 / args.ratelimit
        execute([
            'scrapy', 'crawl', 'xsscrapy',
            '-a', f'url={target}',
            '-a', f'user={args.login}',
            '-a', f'pw={args.password}',
            '-a', f'basic={str(args.basic).lower()}',
            '-a', f'cookie_key={cookie_key}',
            '-a', f'cookie_value={cookie_value}',
            '-s', f'CONCURRENT_REQUESTS={args.connections}',
            '-s', f'CONCURRENT_REQUESTS_PER_DOMAIN={1 if args.ratelimit else args.connections}',
            '-s', f'DOWNLOAD_DELAY={delay}',
            '-s', 'RANDOMIZE_DOWNLOAD_DELAY=False',
        ])
    except KeyboardInterrupt:
        sys.exit()


def main():
    args = get_args()
    validate_options(args)
    if args.input_file:
        targets = load_targets(args.input_file)
        return run_batch(args, targets)
    return run_single(args, args.url)


if __name__ == '__main__':
    sys.exit(main())
