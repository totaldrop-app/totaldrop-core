#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Unit tests for `tools/l10n_codegen.py`."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import l10n_codegen

REPO_ROOT = Path(__file__).resolve().parent.parent
REAL_L10N_DIR = REPO_ROOT / "l10n"


class L10nCodegenTests(unittest.TestCase):
    def test_real_35_locale_catalog_validates_cleanly(self) -> None:
        bundle, errors = l10n_codegen.load_and_validate(REAL_L10N_DIR)
        self.assertEqual(errors, [])
        assert bundle is not None
        self.assertEqual(len(l10nn := l10n_codegen.CANONICAL_TAGS), 35)
        self.assertIn("tr", l10nn)
        self.assertTrue(bundle.is_reviewed("en"))
        self.assertTrue(bundle.is_reviewed("tr"))
        self.assertFalse(bundle.is_reviewed("ar"))
        self.assertEqual(bundle.direction("ar"), "rtl")
        self.assertEqual(bundle.direction("fa"), "rtl")
        self.assertEqual(bundle.direction("he"), "rtl")
        self.assertEqual(bundle.direction("ur"), "rtl")
        self.assertEqual(bundle.direction("tr"), "ltr")

    def test_critical_keys_fall_back_to_english_for_unreviewed_locales(self) -> None:
        bundle, errors = l10n_codegen.load_and_validate(REAL_L10N_DIR)
        self.assertEqual(errors, [])
        assert bundle is not None
        en_strings = bundle.effective_app_strings("en")
        tr_strings = bundle.effective_app_strings("tr")
        ar_strings = bundle.effective_app_strings("ar")
        # Reviewed Turkish keeps its native critical string:
        self.assertNotEqual(
            tr_strings["verificationTitle"], en_strings["verificationTitle"]
        )
        # Unreviewed Arabic falls back to English on critical security strings,
        # while keeping Arabic non-critical strings:
        self.assertEqual(
            ar_strings["verificationTitle"], en_strings["verificationTitle"]
        )
        self.assertEqual(ar_strings["receiveAccept"], en_strings["receiveAccept"])
        self.assertNotEqual(ar_strings["homeSendTitle"], en_strings["homeSendTitle"])

    def test_emits_deterministic_winui_apple_web_and_summary_bundles(self) -> None:
        bundle, errors = l10n_codegen.load_and_validate(REAL_L10N_DIR)
        self.assertEqual(errors, [])
        assert bundle is not None

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            winui_dir = tmp_path / "Strings"
            l10n_codegen.emit_winui_resw(bundle, winui_dir)
            locales_manifest = json.loads(
                (winui_dir / "locales.json").read_text(encoding="utf-8")
            )
            self.assertEqual(locales_manifest["localeCount"], 35)
            for tag in l10n_codegen.CANONICAL_TAGS:
                resw_file = winui_dir / tag / "Resources.resw"
                self.assertTrue(resw_file.is_file(), f"missing {resw_file}")
                root = ET.fromstring(resw_file.read_text(encoding="utf-8"))
                self.assertEqual(root.tag, "root")

            xcstrings_file = tmp_path / "Resources" / "Localizable.xcstrings"
            l10n_codegen.emit_apple_xcstrings(bundle, xcstrings_file)
            xc = json.loads(xcstrings_file.read_text(encoding="utf-8"))
            self.assertEqual(xc["sourceLanguage"], "en")
            self.assertEqual(xc["version"], "1.0")
            ver_locs = xc["strings"]["verificationTitle"]["localizations"]
            self.assertEqual(len(ver_locs), 35)
            self.assertEqual(
                ver_locs["ar"]["stringUnit"]["value"],
                ver_locs["en"]["stringUnit"]["value"],
            )
            self.assertEqual(ver_locs["tr"]["stringUnit"]["state"], "translated")
            self.assertEqual(
                xc["strings"]["homeSendTitle"]["localizations"]["ar"]["stringUnit"][
                    "state"
                ],
                "needs_review",
            )

            web_dir = tmp_path / "i18n"
            l10n_codegen.emit_web_json(bundle, web_dir)
            web_manifest = json.loads(
                (web_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(web_manifest["localeCount"], 35)
            ar_web = json.loads((web_dir / "ar.json").read_text(encoding="utf-8"))
            self.assertEqual(ar_web["dir"], "rtl")
            self.assertFalse(ar_web["reviewed"])
            self.assertEqual(
                ar_web["strings"]["verificationTitle"],
                bundle.app_catalogs["en"]["verificationTitle"],
            )

            summary_file = tmp_path / "summary.json"
            l10n_codegen.emit_summary_json(bundle, summary_file)
            summary = json.loads(summary_file.read_text(encoding="utf-8"))
            self.assertEqual(summary["localeCount"], 35)

    def test_rejects_bidi_override_and_placeholder_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / "l10n"
            shutil.copytree(REAL_L10N_DIR, copied)
            fr_path = copied / "app" / "app_fr.arb"
            fr_obj = json.loads(fr_path.read_text(encoding="utf-8"))
            fr_obj["sendShareText"] = "Bad {wrongPlaceholder} \u202Espoof"
            fr_path.write_text(
                json.dumps(fr_obj, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            bundle, errors = l10n_codegen.load_and_validate(copied)
            self.assertIsNone(bundle)
            joined = "\n".join(errors)
            self.assertIn("forbidden control/bidi char U+202E", joined)
            self.assertIn("placeholder mismatch", joined)

    def test_rejects_empty_critical_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / "l10n"
            shutil.copytree(REAL_L10N_DIR, copied)
            status_path = copied / "status.json"
            status_obj = json.loads(status_path.read_text(encoding="utf-8"))
            status_obj["critical"] = []
            status_path.write_text(
                json.dumps(status_obj, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            bundle, errors = l10n_codegen.load_and_validate(copied)
            self.assertIsNone(bundle)
            self.assertTrue(
                any("`critical` must be a non-empty list of strings" in err for err in errors),
                errors,
            )

    def test_regional_variant_gates_critical_keys_by_supplying_layer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / "l10n"
            shutil.copytree(REAL_L10N_DIR, copied)

            status_path = copied / "status.json"
            status_obj = json.loads(status_path.read_text(encoding="utf-8"))
            pt_br_path = copied / "app" / "app_pt_BR.arb"
            pt_br_obj = json.loads(pt_br_path.read_text(encoding="utf-8"))

            # Remove verificationTitle and homeSendTitle from pt-BR so both inherit from pt.
            pt_br_obj.pop("verificationTitle", None)
            pt_br_obj.pop("homeSendTitle", None)
            pt_br_path.write_text(
                json.dumps(pt_br_obj, ensure_ascii=False, indent=2), encoding="utf-8"
            )

            # Case 1: pt-BR is reviewed, but base layer `pt` is unreviewed.
            status_obj["languages"]["pt-BR"]["reviewed"] = True
            status_obj["languages"]["pt-BR"]["draft"] = []
            status_obj["languages"]["pt"]["reviewed"] = False
            status_obj["languages"]["pt"]["draft"] = []
            status_path.write_text(
                json.dumps(status_obj, ensure_ascii=False, indent=2), encoding="utf-8"
            )

            bundle, errors = l10n_codegen.load_and_validate(copied)
            self.assertEqual(errors, [])
            assert bundle is not None
            en_strings = bundle.app_catalogs["en"]
            pt_br_effective = bundle.effective_app_strings("pt-BR")

            # Inherited critical string from unreviewed `pt` must fall back to English.
            self.assertEqual(
                pt_br_effective["verificationTitle"], en_strings["verificationTitle"]
            )
            # Directly supplied critical string from reviewed `pt-BR` stays translated.
            self.assertEqual(
                pt_br_effective["receiveAccept"], bundle.app_catalogs["pt-BR"]["receiveAccept"]
            )
            # Apple String Catalog reflects supplying layer's draft state for non-critical fallback.
            xc = l10n_codegen.build_apple_xcstrings(bundle)
            self.assertEqual(
                xc["strings"]["homeSendTitle"]["localizations"]["pt-BR"]["stringUnit"]["state"],
                "needs_review",
            )
            self.assertEqual(
                xc["strings"]["verificationTitle"]["localizations"]["pt-BR"]["stringUnit"]["value"],
                en_strings["verificationTitle"],
            )

            # Case 2: Both `pt-BR` and `pt` are reviewed, but `pt` marks verificationTitle as draft.
            status_obj["languages"]["pt"]["reviewed"] = True
            status_obj["languages"]["pt"]["draft"] = ["verificationTitle"]
            status_path.write_text(
                json.dumps(status_obj, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            bundle2, errors2 = l10n_codegen.load_and_validate(copied)
            self.assertEqual(errors2, [])
            assert bundle2 is not None
            self.assertEqual(
                bundle2.effective_app_strings("pt-BR")["verificationTitle"],
                en_strings["verificationTitle"],
            )

            # Case 3: `pt-BR` is unreviewed while `pt` is reviewed with no drafts.
            # Because review status is per-language, an unreviewed regional variant
            # must still fall back to English for critical strings inherited from `pt`
            # and keep inherited non-critical strings marked `needs_review`.
            status_obj["languages"]["pt-BR"]["reviewed"] = False
            status_obj["languages"]["pt"]["reviewed"] = True
            status_obj["languages"]["pt"]["draft"] = []
            status_path.write_text(
                json.dumps(status_obj, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            bundle3, errors3 = l10n_codegen.load_and_validate(copied)
            self.assertEqual(errors3, [])
            assert bundle3 is not None
            pt_br_eff3 = bundle3.effective_app_strings("pt-BR")
            self.assertEqual(pt_br_eff3["verificationTitle"], en_strings["verificationTitle"])
            self.assertEqual(pt_br_eff3["receiveAccept"], en_strings["receiveAccept"])
            xc3 = l10n_codegen.build_apple_xcstrings(bundle3)
            self.assertEqual(
                xc3["strings"]["homeSendTitle"]["localizations"]["pt-BR"]["stringUnit"]["state"],
                "needs_review",
            )

            # Case 4: Both `pt-BR` and `pt` are reviewed, but `pt-BR` lists an inherited
            # critical key (`verificationTitle`) in its own `draft` list.
            status_obj["languages"]["pt-BR"]["reviewed"] = True
            status_obj["languages"]["pt-BR"]["draft"] = ["verificationTitle"]
            status_path.write_text(
                json.dumps(status_obj, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            bundle4, errors4 = l10n_codegen.load_and_validate(copied)
            self.assertEqual(errors4, [])
            assert bundle4 is not None
            self.assertEqual(
                bundle4.effective_app_strings("pt-BR")["verificationTitle"],
                en_strings["verificationTitle"],
            )

    def test_missing_key_fallback_to_english_is_marked_needs_review_in_xcstrings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / "l10n"
            shutil.copytree(REAL_L10N_DIR, copied)

            for rel in ("app/app_ar.arb", "app/app_pt.arb", "app/app_pt_BR.arb"):
                arb_path = copied / rel
                obj = json.loads(arb_path.read_text(encoding="utf-8"))
                obj.pop("homeSendTitle", None)
                arb_path.write_text(
                    json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8"
                )

            status_path = copied / "status.json"
            status_obj = json.loads(status_path.read_text(encoding="utf-8"))
            status_obj["languages"]["pt"]["reviewed"] = True
            status_obj["languages"]["pt"]["draft"] = []
            status_obj["languages"]["pt-BR"]["reviewed"] = True
            status_obj["languages"]["pt-BR"]["draft"] = []
            status_path.write_text(
                json.dumps(status_obj, ensure_ascii=False, indent=2), encoding="utf-8"
            )

            bundle, errors = l10n_codegen.load_and_validate(copied)
            self.assertEqual(errors, [])
            assert bundle is not None
            en_val = bundle.app_catalogs["en"]["homeSendTitle"]
            xc = l10n_codegen.build_apple_xcstrings(bundle)
            locs = xc["strings"]["homeSendTitle"]["localizations"]
            for tag in ("ar", "pt-BR"):
                self.assertEqual(locs[tag]["stringUnit"]["value"], en_val)
                self.assertEqual(locs[tag]["stringUnit"]["state"], "needs_review")
            self.assertEqual(locs["en"]["stringUnit"]["state"], "translated")


if __name__ == "__main__":
    unittest.main()
