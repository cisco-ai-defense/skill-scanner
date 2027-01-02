# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
"""Read what a download command fetches and which files it writes.

Every analyzer that follows a download asks here, so that ``curl -o a URL``,
``curl -fsSLo a URL`` and ``wget -Oa URL`` mean the same to all of them.
"""

from __future__ import annotations

import posixpath
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


@dataclass(frozen=True)
class _Downloader:
    """The options of one program that decide where a download goes."""

    output: str  # letter of the option that names the output file
    output_words: frozenset[str]
    letters: frozenset[str]  # letters that take a value, the output letter included
    words: frozenset[str]  # long options that take a value
    directory: frozenset[str]  # options whose value is the target directory
    unclear: frozenset[str]  # with these, a file name or a URL comes from somewhere else
    prints: bool = False  # whether the response goes to standard output without an option


CURL_LETTERS_WITH_VALUE = frozenset("AbcCdDeEFHKmoPQrtTuUwXxYyz")
CURL_WORDS_WITH_VALUE = _words(
    """--abstract-unix-socket --alt-svc --aws-sigv4 --cacert --capath --cert --cert-type --ciphers --config
    --connect-timeout --connect-to --continue-at --cookie --cookie-jar --create-file-mode --crlfile --curves --data
    --data-ascii --data-binary --data-raw --data-urlencode --doh-url --dump-header --engine --expect100-timeout
    --form --form-string --happy-eyeballs-timeout-ms --header --hostpubmd5 --hostpubsha256 --hsts --interface --json
    --keepalive-time --key --key-type --limit-rate --local-port --max-filesize --max-redirs --max-time --netrc-file
    --noproxy --output-dir --parallel-max --pass --pinnedpubkey --preproxy --proto --proto-default --proto-redir
    --proxy --proxy-header --proxy-user --proxy1.0 --pubkey --quote --random-file --range --rate --referer --request
    --request-target --resolve --retry --retry-delay --retry-max-time --service-name --socks4 --socks4a --socks5
    --socks5-hostname --speed-limit --speed-time --stderr --time-cond --tls-max --tls13-ciphers --trace
    --trace-ascii --unix-socket --upload-file --url-query --user --user-agent --variable --write-out"""
)
_CURL = _Downloader(
    "o",
    _words("--output"),
    CURL_LETTERS_WITH_VALUE,
    CURL_WORDS_WITH_VALUE,
    _words("--output-dir"),
    _words("-J --remote-header-name -K --config"),
    prints=True,
)
_WGET = _Downloader(
    "O",
    _words("--output-document"),
    frozenset("aABDeiIlOoPQRtTUwX"),
    _words(
        """--accept --append-output --base --body-data --body-file --ca-certificate --certificate --config --cut-dirs
        --directory-prefix --domains --execute --exclude-directories --header --input-file --level --limit-rate
        --load-cookies --max-redirect --method --output-file --password --post-data --post-file --private-key
        --prefer-family --progress --quota --referer --reject --save-cookies --secure-protocol
        --timeout --tries --user --user-agent --wait --waitretry"""
    ),
    _words("-P --directory-prefix"),
    _words(
        "-i --input-file --content-disposition -r --recursive -m --mirror -p --page-requisites -e --execute --config"
    ),
)
_ARIA2 = _Downloader(
    "o",
    _words("--out"),
    frozenset("dijklmoSstTx"),
    _words("--dir --input-file --header --max-connection-per-server --split --checksum --user-agent --referer"),
    _words("-d --dir"),
    _words("-i --input-file -T --torrent-file"),
)
_DOWNLOADERS = {
    "aria2c": _ARIA2,
    "axel": _Downloader(
        "o", _words("--output"), frozenset("sonSHU"), _words("--header --user-agent"), frozenset(), frozenset()
    ),
    "curl": _CURL,
    "fetch": _Downloader("o", _words("--output"), frozenset("o"), frozenset(), frozenset(), frozenset()),
    "wget": _WGET,
    "wget2": _WGET,
}
DOWNLOADERS = frozenset(_DOWNLOADERS)


@dataclass(frozen=True)
class Fetch:
    """One download command. ``files`` are written by the command itself, not by a redirection."""

    urls: tuple[str, ...]
    files: tuple[str, ...]
    prints: bool  # whether a response goes to standard output
    unclear: bool  # whether it can also write other files, or fetch other addresses


def read_fetch(argv: Sequence[str]) -> Fetch | None:
    """Read a command that starts with a downloader; None for any other command.

    The words must be free of quotes, redirections and wrappers.
    """
    name = argv[0].rsplit("/", 1)[-1].lower().removesuffix(".exe") if argv else ""
    downloader = _DOWNLOADERS.get(name)
    if downloader is None:
        return None
    urls: list[str] = []
    outputs: list[str] = []
    directory = ""
    remote_names = discards = unclear = options_done = False
    index = 1
    while index < len(argv):
        word = argv[index]
        index += 1
        if options_done or not word.startswith("-") or word == "-":
            urls.append(word)
            continue
        if word == "--":
            options_done = True
            continue
        # The options of this word that take no value, then the one that takes a value.
        option, separator, value = word.partition("=")
        if word.startswith("--"):
            flags = [option]
            takes_value = (
                option in downloader.words
                or option in downloader.output_words
                or (name == "curl" and option == "--url")
            )
        else:
            end = next((i for i, letter in enumerate(word[1:], 1) if letter in downloader.letters), len(word))
            flags = [f"-{letter}" for letter in word[1 : end + 1]]
            option, value = f"-{word[end : end + 1]}", word[end + 1 :]
            separator = value
            takes_value = end < len(word)
        if takes_value and not separator:
            if index >= len(argv):
                unclear = True  # The command goes on in text that is not here
                break
            value = argv[index]
            index += 1
        unclear = unclear or not downloader.unclear.isdisjoint(flags)
        if option in downloader.output_words or (takes_value and option == f"-{downloader.output}"):
            outputs.append(value)
        elif option in downloader.directory:
            directory = value
        elif name == "curl":
            if option == "--url":
                urls.append(value)
            remote_names = remote_names or not {"-O", "--remote-name", "--remote-name-all"}.isdisjoint(flags)
            remote_names = remote_names and option != "--no-remote-name"
            discards = discards or option == "--out-null"

    files: list[str] = []
    prints = False
    for output in outputs:
        if output in {"-", "/dev/stdout"}:
            prints = True
        else:
            # curl puts the directory even before a path that starts with ``/``.
            files.append(f"{directory}/{output}" if directory and name in {"curl", "aria2c"} else output)
    if remote_names or not (outputs or downloader.prints):
        for url in urls:
            file = _remote_name(url, default="" if name == "curl" else "index.html")
            unclear = unclear or not file or any(character in url for character in "{}[]")
            if file:
                files.append(f"{directory}/{file}" if directory else file)
    elif downloader.prints and len(outputs) < max(len(urls), 1) and not discards:
        prints = True
    return Fetch(tuple(urls), tuple(files), prints, unclear)


def _remote_name(url: str, default: str) -> str:
    try:
        path = urlsplit(url if "://" in url else f"http://{url}").path
    except ValueError:
        return ""
    return posixpath.basename(path) or default
