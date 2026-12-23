# Manual checks

What a person checks by hand before each version, and on the first run on each operating system. Component tests run in jsdom and see neither the real webview nor the real keychain: this list covers what they cannot. Started with the manual check of task 12 (M2); add to it whenever a defect is found by hand.

Note for each run: the commit, the operating system and its version, and every step that failed, with what was seen.

## Before starting

- Build the stack from the commit under test: `cd deploy && ./scripts/build.sh && docker compose up -d`. `curl http://localhost:8080/version` must give that commit in `commit`, without `-dirty`.
- Start the clients from the same commit: `cd apps/desktop && pnpm tauri dev`, then `pnpm client bob` and `pnpm client alice-2` in other terminals. Restart them after any change to Rust code.
- Two users, Alice and Bob, friends, Alice with two devices (`alice-2` is her second). Run the whole list once in English and once in French (system language), and once in the light theme and once in the dark one.

- Before a version, update the digests of the images the workflows take from `mirror.gcr.io`, and check those of the server image's base images in `deploy/Dockerfile` (see `CONTRIBUTING.md`).

## Accounts and devices

1. Register with an invitation code; the recovery key is shown once. Sign out, sign in again: the same device and its history come back.
2. Sign in on a second device: the first device shows the new device, with a way to revoke it. Each conversation explains that the new device has no earlier history.
3. Revoke `alice-2` while its window is open: it says "This device was revoked", its account is gone from "Accounts on this computer", and signing in again enrols a new device.
4. Revoke `alice-2` while its window is closed, then start it: its account is gone from the list, the message says its keys and local data were erased, and signing in enrols a new device without history. If it says instead that the data could not be fully erased, start it again: the erasure is finished then.
   - Once, on 2026-12-17 (at `e8143c7`), the sign-in was refused the same way at each attempt. Cause unknown. The server's logs hold two trials that day, and in each one the server refused one sign-in (15:45 and 18:13 UTC; another, seconds before, was started and not finished, as a wrong password leaves it); it received no other sign-in, session or device request until the next trial, which enrolled a new device, and until 18:49 after the second. It did not happen again. If it comes back, note the time and keep the server's logs before anything recreates the container (`docker compose logs --timestamps server > server.log`, in `deploy`).
5. "Sign out and erase this device": confirmation first, then the account is gone from the list and the store directory is deleted (store paths below).
   - With a part that cannot be deleted (macOS and Linux: sign in on a test profile, `chmod 500` its store directory, then erase the device): signed out, and the message says "This device was revoked, but its data could not be fully erased from this computer", never that the account was erased. Give the directory its rights back (`chmod 700`), start Tavern again and submit the instance's address: the directory and its `.erase` file are gone, even with the server stopped.

## Friends

6. Send a request by handle; an unknown handle says so. Accept, decline, cancel.
7. With the DM open on both sides, remove the friend: the DM turns read only at once on both sides, and the composer closes. Become friends again: it can be written in again.
8. Same with a block, the DM open on both sides: read only at once on both sides; the blocked user is never told they are blocked. Unblock.
9. Remove a friend while the other user's window is closed: at their next start the DM is read only.

## Messages

10. Send and receive messages both ways; their order holds with both devices of Alice.
11. Stop the server (`docker compose stop server`) and send a message: it says "waiting for the connection" and the "Connection lost" banner shows. Start the server again: the message leaves and the banner goes away on its own.
12. With the server running, nothing shows "Connection lost" after an action fails for another reason.
13. Unread messages: the DM open at its bottom, put another application in front, have Bob send a message: it stays unread (the count in the list). Bring the window to the front: it is read. Same with the window minimised, and with the DM scrolled up (read only once scrolled to the bottom).
14. A device added after the start of a DM: its history starts with "Messages from before this device was added are not available here."

## Trust

15. The trust screen of a DM: the safety number in 12 groups of 5 digits and its QR code, the same on both sides. Its title, the number, the devices, the alarms and the confirmation of "Mark as verified" all name the other user by display name and handle, in full: a long one wraps, never ends with "…".
16. "Mark as verified" asks first, then the screen shows it verified.

## Layout and names

17. Shrink the window as far as it goes (940 by 600 points): nothing overflows or overlaps in the DM, the trust screen, the friends and the settings (every tab). The settings' tabs stay on one line.
18. A display name of 64 characters, then one of 64 characters without a space, and a handle of 32: names in lists end with "…" (in full on hover), names in the trust screen and in confirmations wrap.
19. A display name written right to left (for example `مريم` or `שרה`): the sentences around it keep their order (a friend request sent, a confirmation, an alarm, the trust screen's title).
20. A display name that starts with U+2069 POP DIRECTIONAL ISOLATE then U+202E RIGHT-TO-LEFT OVERRIDE (paste them from a character viewer, then a few letters): both are taken out, the letters show in their order, and no sentence around them turns around.
21. A display name written `{handle}`: it shows as written, never replaced by a handle.

## Memory

22. The client's memory, always on a release build (a development build adds about 30 MB to the page after scrolling). Fill a test profile with 5,000 messages (see the commit "a tool that fills a test profile's store", `crates/client-core/examples/fill_store.rs`), build with `pnpm tauri build --no-bundle` in `apps/desktop`, and start `target/release/tavern-desktop` (or the same path under `CARGO_TARGET_DIR`) with `TAVERN_PROFILE` naming that profile, its other window closed. On macOS read "Memory" in Activity Monitor and add up `tavern-desktop`, the web page, "Graphics and Media" and "Networking"; note AutoFill, a service of macOS, apart. On Windows use Task Manager, on Linux `ps`, with the webview's processes. Read it:
    - (a) signed in, no DM open;
    - (b) the DM of 5,000 messages open, not scrolled: **under 150 MB**;
    - (c) after scrolling up to its first message: the peak, noted apart, **an alert from 250 MB**;
    - (d) one minute after leaving the DM (the Friends screen).

    Then do (b) to (d) twice more: the peak (c) must not rise from one cycle to the next.

    | macOS, release build | (a) | (b) | (c), three cycles | (d), three cycles |
    |---|---|---|---|---|
    | Read by hand on 2026-12-22, at `b76e69d` | 89.7 MB | 130.9 MB | 236.9 MB (first cycle) | 247.4 MB (first cycle) |
    | Read by hand on 2026-12-23, at `c2e509a`, without a restart between the cycles | | | 192.8, 213.7, 221.6 MB | 189.3, 210.5, 206.3 MB |
    | The web page alone, same reading | | | 128.2, 146.5, 148.3 MB | 130.0, 144.0, 145.2 MB |

    Under the alert of 250 MB. The rule of no rise from one cycle to the next is not strictly met: the web page seems to reach a level, which three cycles do not prove. The rule stays; ten cycles are to be measured at task 14 to tell a level from a leak.

    The first reading (`b76e69d`) by process, in MB:

    | | `tavern-desktop` | Web page | Graphics and Media | Networking | Total |
    |---|---|---|---|---|---|
    | (a) | 34.7 | 33.7 | 14.6 | 6.7 | 89.7 |
    | (b) | 35.6 | 68.0 | 20.6 | 6.7 | 130.9 |
    | (c) | 37.5 | 170.4 | 22.3 | 6.7 | 236.9 |
    | (d) | 37.4 | 141.3 | 62.0 | 6.7 | 247.4 |

    At `b76e69d` a long scroll still skipped messages (step 23). WebKit gives memory back late: a high (d) is no leak by itself, a peak that rises at each cycle may be one.

## A long history

23. In the DM of 5,000 messages of step 22, scroll up past more than 500 messages, then down to the end, with the wheel or the trackpad. The messages follow one another without a jump, both ways, also when a page loads (compare the numbers of the messages just before and just after). Stop in the middle, more than 500 messages up, and have the other user send a message, where the DM is not read only: the text being read does not move, "New messages" shows, and the message stays unread in the list. Press the button: the last message is in sight, the button is gone and the message is read. On Windows and Linux too: the webviews do not all correct the scrolling by themselves.

## On each operating system

The first run on Windows (WebView2) and on Linux (WebKitGTK) does the whole list, then on each version at least 3, 7, 11, 13, 15, 17, 19 and 23.

- The keychain may ask for access on the first start of each profile: allow it.
- Store directories: macOS `~/Library/Application Support/io.github.julienvz.tavern/accounts/`, Windows `%LOCALAPPDATA%\io.github.julienvz.tavern\accounts\`, Linux `~/.local/share/io.github.julienvz.tavern/accounts/`. Each account has a directory with an opaque name; a `<name>.erase` file beside one means an erasure to finish at the next start (when it cannot be written, the index of accounts in the keychain holds it instead).
- macOS: the real keychain, which no other test uses: `cargo test -p tavern-client-core --lib -- --ignored the_keychain`. After item 4, `security dump-keychain | grep '"acct"' | grep alice-2` (attributes only, never `-d`) lists `…#alice-2`, the index of accounts, without any `…#alice-2@<user id>`, the device's record, until the next sign-in.
- Windows, first test: the window at each scale the screen offers. The minimum of 940 by 600 points is larger than some scaled screens (1280 by 800 at 150 % is 853 points wide): [issue #25](https://github.com/JulienVZ/tavern/issues/25).
