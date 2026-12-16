// SPDX-License-Identifier: AGPL-3.0-or-later

//! The interface's settings of a profile (task 12): the theme, kept in a
//! file beside the profile's lock, readable before any sign-in. Never a
//! secret; never the webview's storage.

use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The theme of the interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Theme {
    Light,
    Dark,
    /// The system's, followed as it changes.
    #[default]
    System,
}

/// What the profile keeps of the interface's appearance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Appearance {
    pub(crate) theme: Theme,
}

/// The appearance kept in `path`; the default when there is none or it
/// cannot be read (a damaged file never stops the window).
pub(crate) fn read(path: &Path) -> Appearance {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Keeps `appearance` in `path`, at once: written beside it, made durable,
/// then put in its place, so that a crash leaves the old file or the new.
pub(crate) fn write(path: &Path, appearance: &Appearance) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(appearance).map_err(std::io::Error::other)?;
    let temporary = path.with_extension("json.new");
    {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_appearance_is_kept_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("default.settings.json");
        assert_eq!(read(&path), Appearance::default());
        assert_eq!(read(&path).theme, Theme::System);
        let dark = Appearance { theme: Theme::Dark };
        write(&path, &dark).unwrap();
        assert_eq!(read(&path), dark);
        assert!(!path.with_extension("json.new").exists());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            r#"{"theme":"dark"}"#
        );
    }

    #[test]
    fn a_damaged_file_gives_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("default.settings.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(read(&path), Appearance::default());
        std::fs::write(&path, br#"{"theme":"sepia"}"#).unwrap();
        assert_eq!(read(&path), Appearance::default());
        std::fs::write(&path, br#"{}"#).unwrap();
        assert_eq!(read(&path), Appearance::default());
    }
}
