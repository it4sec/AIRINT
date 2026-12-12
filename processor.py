#!/usr/bin/env python3
"""Classify PDFs using the Producer field emitted by the configured analyzer."""
from __future__ import annotations

import argparse
import codecs
import errno
import json
import logging
import math
import os
import shutil
import stat
import subprocess
import tempfile
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TextIO

import config


LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProducerRule:
    pattern: str
    folded_pattern: str
    folder: Path


@dataclass(frozen=True)
class Settings:
    command: tuple[str, ...]
    working_directory: Path
    timeout: float | None
    output_encoding: str
    output_errors: str
    json_encoding: str
    producer_keys: tuple[str, ...]
    rules: tuple[ProducerRule, ...]
    json_folder: Path
    report_suffixes: tuple[str, ...]
    pdf_extension: str
    json_extension: str


def configured_path(value: str | Path) -> Path:
    """Resolve configured paths relative to BASE_DIR, not the caller's cwd."""
    return (Path(config.BASE_DIR).expanduser() / Path(value).expanduser()).resolve()


def setup_logging() -> Path:
    if config.LOG_FILE_MODE not in ('a', 'w'):
        raise ValueError('LOG_FILE_MODE must be a or w')
    log_file = configured_path(config.LOG_FILE)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        filename=log_file, filemode=config.LOG_FILE_MODE,
        encoding=config.LOG_ENCODING, level=config.LOG_LEVEL,
        format=config.LOG_FORMAT, force=True,
    )
    return log_file


def ensure_directory(folder: Path) -> None:
    if not folder.is_dir():
        folder.mkdir(parents=True, exist_ok=True)
        LOG.info('DIRECTORY CREATED %s', folder)


def validate_folder(value: str | Path) -> Path:
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise ValueError(f'Invalid directory: {value!r}')
    folder = configured_path(value)
    if folder.exists() and not folder.is_dir():
        raise NotADirectoryError(folder)
    return folder


def validate_extension(value: str, name: str) -> str:
    if (not isinstance(value, str) or len(value) < 2
            or not value.startswith('.') or value.count('.') != 1
            or any(c in value for c in '/\\\x00')):
        raise ValueError(f'{name} must be a single filename extension')
    return value


def string_sequence(value: object, name: str) -> tuple[str, ...]:
    if (not isinstance(value, (tuple, list))
            or any(not isinstance(item, str) or '\x00' in item for item in value)):
        raise ValueError(f'{name} must be a sequence of strings without NUL characters')
    return tuple(value)


def load_settings(input_folder: Path) -> Settings:
    """Validate operational configuration and resolve invariant values once."""
    pdf_ext = validate_extension(config.PDF_EXTENSION, 'PDF_EXTENSION').casefold()
    json_ext = validate_extension(config.JSON_EXTENSION, 'JSON_EXTENSION')
    if pdf_ext == json_ext.casefold():
        raise ValueError('PDF_EXTENSION and JSON_EXTENSION must differ')
    output_encoding = config.ANALYZER_OUTPUT_ENCODING
    output_errors = config.ANALYZER_OUTPUT_ERRORS
    json_encoding = config.JSON_ENCODING
    for encoding in (output_encoding, json_encoding):
        codecs.lookup(encoding)
    codecs.lookup_error(output_errors)
    keys = string_sequence(config.PRODUCER_KEY_PATH, 'PRODUCER_KEY_PATH')
    if not keys or not all(keys):
        raise ValueError('PRODUCER_KEY_PATH must contain nonempty keys')

    executable = config.PYTHON_EXECUTABLE
    if not isinstance(executable, (str, Path)) or not str(executable).strip():
        raise ValueError('PYTHON_EXECUTABLE must be a nonempty executable name or path')
    executable_name = str(executable)
    if '\x00' in executable_name:
        raise ValueError('PYTHON_EXECUTABLE contains a NUL character')
    if (isinstance(executable, Path) or os.sep in executable_name
            or (os.altsep and os.altsep in executable_name)):
        executable_name = str(configured_path(executable))
    analyzer = configured_path(config.ANALYZER_PATH)
    args = string_sequence(config.ANALYZER_ARGS, 'ANALYZER_ARGS')
    timeout = config.ANALYZER_TIMEOUT
    if timeout is not None and (isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError('ANALYZER_TIMEOUT must be positive seconds or None')
    cwd = (input_folder if config.ANALYZER_WORKING_DIRECTORY is None
           else validate_folder(config.ANALYZER_WORKING_DIRECTORY))
    if not cwd.is_dir():
        raise NotADirectoryError(cwd)

    if not isinstance(config.KNOWN_PRODUCERS, Mapping):
        raise ValueError('KNOWN_PRODUCERS must map wildcard patterns to directories')
    rules = []
    for pattern, folder in config.KNOWN_PRODUCERS.items():
        if not isinstance(pattern, str) or not pattern.strip() or '\x00' in pattern:
            raise ValueError('Producer patterns must be nonempty strings')
        rules.append(ProducerRule(pattern, pattern.casefold(), validate_folder(folder)))
    suffixes = string_sequence(config.REPORT_SUFFIXES, 'REPORT_SUFFIXES')
    if (not suffixes or len(set(suffixes)) != len(suffixes)
            or any('/' in suffix or '\\' in suffix for suffix in suffixes)):
        raise ValueError('REPORT_SUFFIXES must contain unique filename suffixes without path separators')
    return Settings(
        command=(executable_name, str(analyzer), *args),
        working_directory=cwd, timeout=timeout,
        output_encoding=output_encoding, output_errors=output_errors,
        json_encoding=json_encoding, producer_keys=keys, rules=tuple(rules),
        json_folder=validate_folder(config.JSON_FOLDER), report_suffixes=suffixes,
        pdf_extension=pdf_ext, json_extension=json_ext,
    )


def discover_pdfs(folder: Path, extension: str) -> list[Path]:
    """Snapshot the non-recursive input set before creating destinations."""
    pdfs = []
    with os.scandir(folder) as entries:
        for entry in entries:
            if not entry.name.casefold().endswith(extension):
                continue
            if Path(entry.name).suffix.casefold() != extension:
                continue
            if not entry.is_file(follow_symlinks=False):
                LOG.warning('SKIP non-regular PDF entry %s', entry.path)
                continue
            pdfs.append(Path(entry.path))
    pdfs.sort()
    for pdf in pdfs:
        LOG.info('FOUND PDF %s', pdf)
    return pdfs


def report_paths(pdf: Path, settings: Settings) -> tuple[Path, ...]:
    return tuple(pdf.with_name(f'{pdf.stem}{suffix}{settings.json_extension}')
                 for suffix in settings.report_suffixes)


def report_snapshot(path: Path) -> tuple[int, ...] | None:
    """Read report identity and timestamps in one stat call; reject symlinks."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f'Unsafe report path: {path}')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def log_analyzer_output(name: str, stream: TextIO) -> None:
    """Log captured output in bounded chunks instead of loading it into memory."""
    if not LOG.isEnabledFor(logging.INFO):
        return
    try:
        stream.seek(0)
        while chunk := stream.read(64 * 1024):
            LOG.info('Analyzer %s: %r', name, chunk)
    except (OSError, UnicodeError):
        # A diagnostic-output failure must not invalidate usable metadata.
        LOG.exception('Could not read analyzer %s', name)


def run_analyzer(pdf: Path, settings: Settings) -> None:
    """Run the analyzer; exit 2 is a usable result with parsing diagnostics."""
    command = (*settings.command, str(pdf))
    LOG.info('RUN %r (cwd=%s, timeout=%s)', command,
             settings.working_directory, settings.timeout)
    # File-backed capture bounds memory even for very verbose analyzers.
    with tempfile.TemporaryFile(
        mode='w+', encoding=settings.output_encoding, errors=settings.output_errors,
    ) as stdout, tempfile.TemporaryFile(
        mode='w+', encoding=settings.output_encoding, errors=settings.output_errors,
    ) as stderr:
        try:
            result = subprocess.run(
                command, cwd=settings.working_directory, stdout=stdout,
                stderr=stderr, timeout=settings.timeout, check=False,
            )
        finally:
            for name, stream in (('stdout', stdout), ('stderr', stderr)):
                log_analyzer_output(name, stream)
    LOG.info('Analyzer exit code=%d for %s', result.returncode, pdf)
    if result.returncode not in (0, 2):
        result.check_returncode()
    if result.returncode == 2:
        LOG.warning('Analyzer reported parsing diagnostics (exit code 2) for %s; '
                    'continuing with JSON report validation', pdf)


def analyze(pdf: Path, candidates: tuple[Path, ...], settings: Settings) -> Path:
    """Accept exactly one newly created or updated report after analyzer execution."""
    before = {path: report_snapshot(path) for path in candidates}
    run_analyzer(pdf, settings)
    updated = []
    for path, previous in before.items():
        current = report_snapshot(path)
        if current is not None and current != previous:
            updated.append(path)
    if not updated:
        raise FileNotFoundError(f'No new or updated JSON report for {pdf.name}')
    if len(updated) > 1:
        raise ValueError(f'Ambiguous analyzer output: {updated!r}')
    return updated[0]


def read_producer(report: Path, settings: Settings) -> str | None:
    """Read the report object and extract only the configured producer field."""
    LOG.info('READ %s', report)
    with report.open(encoding=settings.json_encoding) as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f'JSON report must contain an object: {report}')
    for key in settings.producer_keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return (value.strip() or None) if isinstance(value, str) else None


def match_producer(producer: str | None, rules: tuple[ProducerRule, ...]) -> ProducerRule | None:
    if not producer:
        return None
    value = producer.casefold()
    for rule in rules:
        if fnmatchcase(value, rule.folded_pattern):
            return rule
    return None


def move_file(source: Path, destination: Path) -> None:
    """Move without overwriting, using hard links or exclusive cross-device copies."""
    if not stat.S_ISREG(source.lstat().st_mode):
        raise ValueError(f'Source is not a regular file: {source}')
    if source == destination:
        LOG.info('ALREADY AT DESTINATION %s', source)
        return
    LOG.info('MOVE %s -> %s', source, destination)
    created = False
    try:
        try:
            os.link(source, destination)
            created = True
        except OSError as exc:
            if exc.errno not in (errno.EXDEV, errno.EPERM, errno.EACCES,
                                 errno.EOPNOTSUPP, errno.ENOSYS, errno.EMLINK):
                raise
            LOG.info('Using exclusive copy for %s', source)
            with source.open('rb') as src, destination.open('xb') as dst:
                created = True
                shutil.copyfileobj(src, dst)
            shutil.copystat(source, destination)
        source.unlink()
    except (OSError, KeyboardInterrupt):
        if created and source.exists():
            try:
                destination.unlink()
                LOG.warning('Removed incomplete destination %s', destination)
            except OSError:
                LOG.exception('Destination cleanup failed: %s', destination)
        raise
    LOG.info('MOVED %s -> %s', source, destination)


def move_pair(pdf: Path, report: Path, pdf_folder: Path, json_folder: Path) -> None:
    """Preflight both destinations; restore the PDF if the report move fails."""
    pdf_destination = pdf_folder / pdf.name
    json_destination = json_folder / report.name
    for source, destination in ((pdf, pdf_destination), (report, json_destination)):
        if source != destination and os.path.lexists(destination):
            raise FileExistsError(f'Destination already exists: {destination}')
    for folder in dict.fromkeys((pdf_folder, json_folder)):
        ensure_directory(folder)
    move_file(pdf, pdf_destination)
    try:
        move_file(report, json_destination)
    except (OSError, ValueError, KeyboardInterrupt):
        # Do not roll back if interruption occurred after the report was moved.
        if pdf != pdf_destination and (report == json_destination or report.exists()):
            LOG.warning('JSON move failed; attempting PDF rollback')
            try:
                move_file(pdf_destination, pdf)
            except (OSError, ValueError, KeyboardInterrupt):
                LOG.exception('ROLLBACK FAILED: check %s and %s', pdf, pdf_destination)
        raise


def process_pdf(pdf: Path, candidates: tuple[Path, ...], settings: Settings) -> str:
    LOG.info('PROCESS %s', pdf)
    report = analyze(pdf, candidates, settings)
    # Classify from decoded Producer metadata, not report-wide diagnostics.
    producer = read_producer(report, settings)
    LOG.info('PRODUCER %s: %r', pdf.name, producer)
    rule = match_producer(producer, settings.rules)
    if rule is None:
        LOG.info('KEEP PDF and JSON in input folder: %s; %s (no producer match)', pdf, report)
        return 'unmatched'
    LOG.info('MATCH %r -> %s', rule.pattern, rule.folder)
    move_pair(pdf, report, rule.folder, settings.json_folder)
    return 'matched'


def process_folder(pdfs: list[Path], settings: Settings) -> Counter[str]:
    # Precompute candidate paths and prevent two input PDFs from sharing a report.
    reports = {pdf: report_paths(pdf, settings) for pdf in pdfs}
    names = Counter(path for candidates in reports.values() for path in candidates)
    counts: Counter[str] = Counter()
    for pdf, candidates in reports.items():
        try:
            if any(names[path] > 1 for path in candidates):
                raise ValueError('PDF shares a possible JSON filename with another PDF')
            counts[process_pdf(pdf, candidates, settings)] += 1
        except KeyboardInterrupt:
            LOG.warning('INTERRUPTED during %s', pdf)
            raise
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            counts['errors'] += 1
            LOG.exception('FAILED %s; continuing with next PDF', pdf)
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path, help='Folder containing PDF files (non-recursive)')
    args = parser.parse_args()
    try:
        log_file = setup_logging()
    except (OSError, ValueError, TypeError, AttributeError, LookupError, RuntimeError) as exc:
        parser.exit(1, f'Cannot initialize log: {exc}\n')

    LOG.info('START folder=%s', args.folder)
    try:
        folder = args.folder.expanduser().resolve()
        if not folder.is_dir():
            raise NotADirectoryError(folder)
        settings = load_settings(folder)
        LOG.info('CONFIG %r log_file=%s', settings, log_file)
        pdfs = discover_pdfs(folder, settings.pdf_extension)
        LOG.info('FOUND %d PDFs', len(pdfs))
        if pdfs and not Path(settings.command[1]).is_file():
            raise FileNotFoundError(settings.command[1])
        for destination in dict.fromkeys(rule.folder for rule in settings.rules):
            ensure_directory(destination)
        counts = process_folder(pdfs, settings)
    except KeyboardInterrupt:
        LOG.warning('Processing interrupted')
        print(f'Interrupted. See {log_file}')
        return 130
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError, LookupError) as exc:
        LOG.exception('Processing failed')
        parser.exit(1, f'{exc}\nSee {log_file}\n')

    summary = (f'Total: {len(pdfs)} | Matched: {counts["matched"]} | '
               f'Unmatched: {counts["unmatched"]} | Errors: {counts["errors"]}')
    LOG.info('FINISH %s', summary)
    print(summary)
    print(f'Log: {log_file}')
    return int(bool(counts['errors']))


if __name__ == '__main__':
    raise SystemExit(main())
