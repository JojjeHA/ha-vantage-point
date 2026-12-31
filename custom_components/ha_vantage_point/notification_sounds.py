"""Optional Companion App payloads. Audio preferences never change alert policy."""

import re
from dataclasses import dataclass

LEVELS = ("medium", "high", "critical")
MODES = ("standard", "ios", "android")
KEYS = ("sound_medium", "sound_high", "sound_critical_level")


def valid_sound(name):
    """Allow a bundled filename or an Android channel name, never a path."""
    return isinstance(name, str) and (
        not name
        or bool(re.fullmatch(r"[\w][\w .()+-]{0,119}", name))
        and ".." not in name
    )


@dataclass(frozen=True)
class SoundSettings:
    mode: str = "standard"
    names: tuple = ("", "", "")
    critical: bool = False
    minimum: str = "critical"
    volume: int = 50

    @classmethod
    def from_options(cls, options):
        mode = options.get("sound_mode")
        minimum = options.get("sound_minimum", "critical")
        volume = options.get("sound_volume", 50)
        valid = minimum in LEVELS and type(volume) is int and 0 <= volume <= 100
        return cls(
            mode if mode in MODES else "standard",
            tuple(
                name if valid_sound(name) else ""
                for name in (options.get(k, "") for k in KEYS)
            ),
            valid and options.get("sound_critical") is True,
            minimum if valid else "critical",
            volume if valid else 50,
        )

    def payload(self, severity, deferred=False):
        if self.mode == "standard" or severity not in LEVELS:
            return {}
        index = LEVELS.index(severity)
        name = self.names[index]
        if self.mode == "android":
            return {"channel": name} if name else {}
        if self.critical and not deferred and index >= LEVELS.index(self.minimum):
            return {
                "push": {
                    "sound": {
                        "name": name or "default",
                        "critical": 1,
                        "volume": self.volume / 100,
                    }
                }
            }
        return {"push": {"sound": name or "default"}}


# Filenames from the Companion App documentation. System imports vary by iOS version.
IOS_SOUNDS = (
    "default",
    "Anticipate.caf",
    "Bloom.caf",
    "Calypso.caf",
    "Choo_Choo.caf",
    "Descent.caf",
    "Fanfare.caf",
    "Ladder.caf",
    "Spell.caf",
    "Suspense.caf",
    "Swish.caf",
    "Telegraph.caf",
    "Tink.caf",
    "Tiptoes.caf",
    "Tock.caf",
    "Typewriters.caf",
    "Update.caf",
    "alarm.caf",
)
