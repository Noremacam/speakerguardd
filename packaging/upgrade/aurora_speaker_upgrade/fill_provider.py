# SPDX-License-Identifier: MIT
# Copyright (c) 2026 The Aurora Silicon Contributors
"""Linux-side lsm2 parameter fill provider interface.

Short lsm2 presets in the pinned macOS 27.2 restore image omit base-schema
parameters that AudioDSP supplies at load time. A Linux fill provider computes
`lsm2-param-fill.bin` directly from the staged restore image files (the
AudioDSP binary and the AID/Common tunings) with no macOS runtime.

No Apple values, offsets or tables live here: a provider derives values solely
from the staged restore image passed at runtime. Until the IPSW derivation
backend lands, the default provider reports `FillUnavailable` so callers can
keep their current fail-closed behaviour (or legacy readback fallback until
readback removal merges together with the derivation).
"""
import hashlib
import json

from .asahi_firmware import audio_tuning, lsm2_fill


class FillError(ValueError):
    """A Linux fill provider could not produce a valid lsm2 parameter fill."""


class FillUnavailable(FillError):
    """No Linux fill derivation backend is wired for this preset yet."""


class FillProvider:
    """Base interface for deriving lsm2-param-fill.bin on Linux from the IPSW."""

    name = "ipsw"

    def read_parameters(self, strip_path, effect, files, audiodsp_path, component_sha256):
        """Return {'unit_version': int, 'component_sha256': str, 'published': [...]}
        for one short lsm2 preset, using only `files` and `audiodsp_path`."""
        raise NotImplementedError

    def derive(self, bundle, audiodsp_path, component_sha256):
        """Derive validated `lsm2-param-fill.bin` bytes for `bundle`, or None
        when the bundle carries no short lsm2 presets."""
        if not lsm2_fill.needs_fill(bundle):
            return None
        if not audiodsp_path:
            raise FillError("staged AudioDSP path is required for Linux lsm2 fill derivation")
        m = json.loads(bundle[audio_tuning.MANIFEST])
        aid = m.get("aid")
        build = m.get("macos_build")
        unit_id = m.get("unit_id")
        if not aid or not build or not unit_id:
            raise FillError("bundle manifest is missing aid, macos_build or unit_id")
        files = {k: v for k, v in bundle.items() if k != audio_tuning.MANIFEST}

        def _readback(strip_path, effect, bundle_files):
            result = self.read_parameters(strip_path, effect, bundle_files, audiodsp_path, component_sha256)
            if not isinstance(result, dict):
                raise FillError("fill provider returned a non-dict parameter record")
            if result.get("component_sha256") != component_sha256:
                raise FillError("fill provider component_sha256 does not match the staged AudioDSP")
            return result

        try:
            data = lsm2_fill.collect(files, aid, build, unit_id, readback=_readback)
            if data is not None:
                lsm2_fill.validate_configuration(data, bundle, aid)
        except FillError:
            raise
        except (ValueError, KeyError, TypeError) as e:
            raise FillError(str(e)) from None
        return data


class CallableFillProvider(FillProvider):
    """Adapts a plain read_parameters callable into a FillProvider."""

    def __init__(self, fn, name="ipsw"):
        self._fn = fn
        self.name = name

    def read_parameters(self, strip_path, effect, files, audiodsp_path, component_sha256):
        return self._fn(strip_path, effect, files, audiodsp_path, component_sha256)


class UnavailableFillProvider(FillProvider):
    """Placeholder until the IPSW lsm2 derivation backend is wired."""

    name = "unavailable"

    def read_parameters(self, strip_path, effect, files, audiodsp_path, component_sha256):
        raise FillUnavailable("Linux lsm2 fill derivation from the pinned restore image is not wired yet")


_DEFAULT_PROVIDER = UnavailableFillProvider()


def default_provider():
    """Return the active Linux fill provider."""
    return _DEFAULT_PROVIDER


def has_linux_provider(provider=None):
    """Whether an active Linux fill derivation backend is wired."""
    active = _DEFAULT_PROVIDER if provider is None else provider
    return not isinstance(active, UnavailableFillProvider)


def derive(bundle, audiodsp_path, component_sha256, provider=None):
    """Derive `lsm2-param-fill.bin` using `provider` (or the default provider)."""
    active = _DEFAULT_PROVIDER if provider is None else provider
    return active.derive(bundle, audiodsp_path, component_sha256)


def digest_matches(fill_bytes, expected_hex):
    """True when sha256(fill_bytes) matches `expected_hex` (full or prefix)."""
    if not isinstance(fill_bytes, (bytes, bytearray)) or not isinstance(expected_hex, str):
        return False
    want = expected_hex.strip().lower()
    if not want or len(want) > 64 or any(c not in "0123456789abcdef" for c in want):
        return False
    return hashlib.sha256(fill_bytes).hexdigest().startswith(want)
