#!/usr/bin/env python3
"""Copies the KEY's own drawing functions out of src/ into one header, so the screen test runs the real code.
Each name is a function defined at the start of a line and closed by a } at the start of a line.
usage: extract.py <src> > drawing.h      extract.py <src> vault > vault.h      extract.py <src> nostr > nostr.h"""
import re, sys, os
src = sys.argv[1]
WANT = [("key/battery_dim.inc", ["blend565"]),
        ("key/brand.inc", ["ebMix", "ebTarget", "ebMarkSmall"]),
        ("key/menus.inc", ["blitA4"]),
        ("key/bunker.inc", ["uiHeaderCaps", "uiMenuIcon", "uiCapsWidth", "uiFitCaps", "uiIconTitle", "uiHeaderIcon", "uiHeader", "uiNoHeader", "uiBigTick"]),
        ("key/brand.inc", ["uiTrackWidth", "uiCornerAnswers", "uiTrackLabel", "uiHoldFooter", "uiUpper", "uiListCard", "uiRows"]),
        ("key/menus.inc", ["dispCardList", "pinDrawLabel"]),
        ("key/battery_dim.inc", ["uiWrapCentre"]),
        ("bitcoin_menu.inc", ["btcMsCount", "btcDoorDraw", "psbtDrawAddrWrapped"])]
# VAULT mode's menus and the pairing questions (test_vault.h has what is around them).
VAULT = [("passkey_life.inc", ["pkPage", "pkAsk", "pkIconRows", "btYesNo", "btAppPaired", "btPhonesLine", "btPairFlag", "btPairFlagSet", "btPairFromMenu",
                               "btPairAfterRestart", "btPairAtNostrUnlock", "btModeNow", "runPhonesPage", "pkRegulatory", "pkDeviceMenu", "pkSettings", "pkMenu", "totpYesNo", "totpDraw", "totpDelete", "totpNoCode"]),
         ("key/brand.inc", ["uiCornerTop"])]
# The page of the "no touch, no signature" rule (test_press.h has the pretend signer around it).
PRESS = [("key/press.inc", ["pressAsk"]), ("key/approval.inc", ["newAppAsk"])]
# First setup's two questions and the start of the genuine check (test_setup.h has what is around them).
SETUP = [("passphrase.h", ["=static const uint8_t PP_ICON_NEWWALLET_A4[", "=static const uint8_t PP_ICON_RESTORE_A4[", "ppIconNewWallet32", "ppIconRestore32", "ppCard32"]),
         ("key/restore.inc", ["obIconCheck", "obIconArrow", "obTwoCards", "obGenuine", "obNewOrRestore", "obFinishPage"]),
         ("key/brand.inc", ["holdBarBegin", "holdBarDrawn", "holdBarTick", "verifyFade", "verifyHoldIcon", "pinVerifyChord"])]
# An old password kept by CHANGE PASSWORD: its menu and its two answers (test_old.h has a pretend vault around them).
OLD = [("key/passkeys.inc", ["pkFitText"]), ("passkey_life.inc", ["pwRowsPick", "pwIsOld", "pwOldBase", "pwOldNote", "pwLiveOf", "pwOldRestore", "pwOldResolve", "pwMore"])]
# Where a passphrase is asked for, and the card with its seven words (test_pass.h has a pretend camera around them).
PASS = [("key/radio_power.inc", ["uiAsk"]),
        ("passphrase.h", ["=static const uint8_t PP_ICON_DOOR_A4[", "ppIconWords", "ppIconKeys", "ppIconQr", "ppIconCard", "ppIconDoor", "ppCard", "ppNotice", "ppEntryMethod", "ppCheckNow", "ppCollectDoor"]),
        ("seed_card_core.h", ["scCheckWord", "scJoin"]),
        ("seed_card_test.h", ["scWaitKey", "scRows", "scSideName", "scRealPage", "scRealReview", "scPassFromCard"]),
        ("dice_roll.h", ["diceRollHash", "diceDrawFace", "diceDrawGrid", "diceDrawHash", "diceRollDraw", "=struct DiceQuality {", "diceQuality", "diceReviewDraw", "diceRollReview", "diceRollFinish", "runDiceRoll"]),
        ("passphrase_app.h", ["ppaPage", "ppaMake", "ppaDrawWords", "ppaShowPrint", "ppaPrintBySigner", "ppaPrintByWords", "ppaPrint", "ppaNew", "ppaTest", "runPassphraseApp"])]
# The NOSTR page and Settings (test_nostr.h has what is around them). "=" is a table or a struct, copied to its closing };
NOSTR = [("key/menus.inc", ["menuPick", "browsersLine", "nostrSites", "nostrApps", "runNostrMenu", "networkChangeMode", "runNetworkMenu", "runScreenMenu", "runSoundMenu", "runSleepMenu",
                            "=struct AdvRow", "=static const AdvRow kAdvRows[]", "drawRcmMark", "regTracked", "regDraw", "runAdvancedMenu", "runDeviceMenu", "runSecurityMenu", "runSettingsMenu"])]
# The page before a restart, and a wait page with a count (test_work.h).
WORK = [("key/sleep.inc", ["restartPage"]), ("passkey_life.inc", ["pkProgress"])]
for path, names in (WORK if "work" in sys.argv[2:] else PASS if "pass" in sys.argv[2:] else OLD if "old" in sys.argv[2:] else SETUP if "setup" in sys.argv[2:] else PRESS if "press" in sys.argv[2:] else VAULT if "vault" in sys.argv[2:] else NOSTR if "nostr" in sys.argv[2:] else WANT):
    text = open(os.path.join(src, path), encoding="utf-8").read()
    for n in names:
        if n[0] == "=":
            i = text.index("\n" + n[1:]) + 1; e = text.index("};", i) + 2
            print("// " + path); print(text[i:e]); print(); continue
        m = None
        for c in re.finditer(r"^(?:static |inline |__attribute__\(\(unused\)\) )*[\w ]+[\w*]\s*\*?\s*" + n + r"\s*\(", text, re.M):
            brace, semi = text.find("{", c.end()), text.find(";", c.end())
            if brace != -1 and (semi == -1 or brace < semi): m = c
        if not m: sys.exit("extract.py: %s not found in %s" % (n, path))
        line_end = text.find("\n", text.find("{", m.end()))
        first = text[m.start():line_end]
        end = line_end if first.count("{") == first.count("}") else text.index("\n}", line_end) + 2
        print("// " + path); print(text[m.start():end]); print()
