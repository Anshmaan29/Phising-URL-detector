"""Feature extraction utilities for phishing URL detection.

This module exposes two main functions:

* has_ip(url): return 1 if the URL contains an IP address in place of the hostname, else 0.
* extract_features(url): return a dictionary with all numeric features required by the model.

The implementation is defensive: it never raises an exception for bad inputs and will
fallback to safe defaults when the URL is malformed or empty.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, Any
from urllib.parse import urlparse

import tldextract


def _safe_parse_url(url: str):
	"""Parse URL safely and return a ParseResult.

	If the URL is missing a scheme (e.g. "example.com"), prepend "http://" so that
	urlparse can still separate hostname and path correctly.
	"""

	if not isinstance(url, str):
		url = ""

	url = url.strip()
	if not url:
		# Empty URL -> treat as http://
		return urlparse("")

	# If no scheme is present, prepend http:// for consistent parsing
	if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
		url = "http://" + url

	try:
		return urlparse(url)
	except Exception:
		# Fallback to parsing an empty string
		return urlparse("")


def has_ip(url: str) -> int:
	"""Return 1 if the URL's hostname is an IP address, else 0.

	The function is robust against malformed URLs and non-string inputs.
	"""

	parsed = _safe_parse_url(url)
	host = parsed.hostname or ""

	if not host:
		return 0

	# Strip square brackets for IPv6 literals like [2001:db8::1]
	host_clean = host.strip("[]")

	try:
		ipaddress.ip_address(host_clean)
		return 1
	except ValueError:
		return 0
	except Exception:
		# Any unexpected issue -> consider it not an IP
		return 0


def _count_digits(s: str) -> int:
	return sum(ch.isdigit() for ch in s)


def extract_features(url: str) -> Dict[str, Any]:
	"""Extract URL-based features used by the phishing detection model.

	Features (all numeric):
		- url_length
		- hostname_length
		- path_length
		- count_dots
		- count_hyphens
		- count_at
		- count_question
		- count_equal
		- count_digits
		- has_ip
		- has_https
		- count_subdirs
		- tld_length

	The function never raises and always returns a dict with all keys above.
	"""

	if not isinstance(url, str):
		url = ""

	url = url.strip()

	parsed = _safe_parse_url(url)

	# Basic components
	full_url = url
	url_length = len(full_url)

	hostname = parsed.hostname or ""
	path = parsed.path or ""

	hostname_length = len(hostname)
	path_length = len(path)

	# Character counts on the full URL string
	count_dots = full_url.count(".")
	count_hyphens = full_url.count("-")
	count_at = full_url.count("@")
	count_question = full_url.count("?")
	count_equal = full_url.count("=")
	count_digits = _count_digits(full_url)

	# Binary features
	has_ip_flag = has_ip(full_url)

	# "https" anywhere in the scheme or in the full URL (defensive)
	scheme = parsed.scheme or ""
	has_https = 1 if "https" in scheme.lower() or "https" in full_url.lower() else 0

	# Subdirectories in the path ("/a/b/c" -> 3 segments but 2 subdirs after the first)
	# We'll count non-empty segments and subtract 1 (cannot go below 0).
	segments = [seg for seg in path.split("/") if seg]
	count_subdirs = max(len(segments) - 1, 0)

	# TLD extraction using tldextract; robust to bad URLs
	try:
		ext = tldextract.extract(full_url)
		tld = ext.suffix or ""
		tld_length = len(tld)
	except Exception:
		tld_length = 0

	features: Dict[str, Any] = {
		"url_length": url_length,
		"hostname_length": hostname_length,
		"path_length": path_length,
		"count_dots": count_dots,
		"count_hyphens": count_hyphens,
		"count_at": count_at,
		"count_question": count_question,
		"count_equal": count_equal,
		"count_digits": count_digits,
		"has_ip": has_ip_flag,
		"has_https": has_https,
		"count_subdirs": count_subdirs,
		"tld_length": tld_length,
	}

	return features


__all__ = ["has_ip", "extract_features"]
