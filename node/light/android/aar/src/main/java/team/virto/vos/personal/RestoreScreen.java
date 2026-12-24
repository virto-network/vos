// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.vos.personal;

import android.os.Build;
import android.widget.LinearLayout;

/**
 * A restore from the recovery kit, laid out as its steps, only the next one's button shown: the
 * home and the kit (both kept once this phone knows them: a restore under way, or the device set
 * it holds), the restore opened (a new kit made for it), the kit's delay waited out unless a device
 * of the set answers, then the restore finished. A lost phone left on answers every restore: {@link
 * KitScreen}, opened over this one, removes it. The kit is entered once for the screen's life:
 * {@code :vos} holds it between its flows (at most ten minutes, wiped when the screen closes or the
 * app goes to the background).
 */
final class RestoreScreen extends Screen {
  private final KitStep step = new KitStep();

  private PersonalStatus status;
  private String label = Words.label(Build.MODEL);
  private byte next = KitKind.PHRASE;
  /** The screen drawn again once the restore's delay passed, so its finish is offered then. */
  private final Runnable matured = this::redraw;
  /** The view the redraw is posted on. */
  private LinearLayout drawn;

  RestoreScreen(PersonalActivity app) {
    super(app);
  }

  @Override
  String title() {
    return "Restore from a recovery kit";
  }

  @Override
  void shown() {
    app.holdKit();
    app.read(
        (personal, prompts, refused) -> personal.status(refused),
        read -> {
          status = read;
          step.read(read);
          redraw();
        },
        refused -> redraw());
  }

  @Override
  void started() {
    // Back from the background, the sitting is opened anew: the kit is entered again.
    app.holdKit();
  }

  @Override
  void closed() {
    unschedule();
    app.forgetKit();
  }

  @Override
  void left() {
    unschedule();
  }

  @Override
  void resumed() {
    // Back on the screen, it is drawn as the time is now.
    redraw();
  }

  private void unschedule() {
    if (drawn != null) {
      drawn.removeCallbacks(matured);
    }
  }

  private boolean restoring() {
    return status != null && status.phase == Phase.RESTORING;
  }

  @Override
  void build(LinearLayout into) {
    if (status == null) {
      into.addView(text("Reading…"));
      return;
    }
    into.addView(
        text(
            "Every device lost: your kit restores your personal space at its home. The restore "
                + "waits for the kit's delay, so a device of yours can still stop one it did not "
                + "ask for."));
    step.build(this, into);
    if (!restoring()) {
      into.addView(heading("2. Open the restore"));
      into.addView(
          status.delayed
              ? warning(
                  "This phone's admin key is not kept in hardware: restored here, your personal"
                      + " space can pair no new device from it. To pair your other devices, "
                      + "restore on a phone whose admin key is kept in hardware.")
              : text(
                  "Restore on a phone that keeps its admin key in hardware (an Ed25519 key in "
                      + "its secure hardware, Android 13 or later): one that does not pairs no "
                      + "new device, and with no other device left none could."));
      into.addView(
          text(
              "Opening the restore makes a new recovery kit for the restored space: its words are"
                  + " shown once, and two of them asked back. It replaces your old kit once this"
                  + " phone shows \"Restored\"."));
      into.addView(text("This phone's name"));
      into.addView(kept(field("Its name on your other devices", label, false), t -> label = t));
      into.addView(text("Your new kit, made for the restored space"));
      into.addView(new KitChoice(this, next, kind -> next = kind).group);
      into.addView(button("Open the restore", v -> open()));
      into.addView(
          text("A lost phone of yours left on answers every restore: remove it with the kit first."));
      into.addView(
          button("Remove a lost phone first", v -> app.open(new KitScreen(app, step))));
      return;
    }
    into.addView(heading("2. Opened ✓"));
    if (status.delayed) {
      into.addView(
          warning(
              "This phone's admin key is not kept in hardware: once restored, it pairs no new "
                  + "device. To pair your other devices, restore on a phone whose key is."));
    }
    into.addView(
        text(
            "Keep your old kit until this phone shows \"Restored\": the new one restores nothing "
                + "before then, nor if the restore is cancelled."));
    into.addView(
        text(
            "If opening it was cut short, or a device of yours answered that it is alive, open it "
                + "again: the kit resumes it, or opens a new one."));
    into.addView(
        buttons(
            button("Open the restore again", v -> open()),
            button("Remove a lost phone first", v -> app.open(new KitScreen(app, step)))));
    long now = System.currentTimeMillis();
    boolean ripe = status.matures > 0 && status.matures <= now;
    into.addView(heading("3. Wait for the kit's delay" + (ripe ? " ✓" : "")));
    unschedule();
    if (!ripe) {
      into.addView(
          text(
              status.matures > 0
                  ? "It takes effect " + Words.when(status.matures, now) + ", unless one of "
                      + "your devices answers that it is alive: then this screen offers to "
                      + "finish it. Should a device stop it, finishing says so."
                  : "The home has not shown its delay yet: try finishing it; if it is too early, "
                      + "the home says so."));
      if (status.matures > 0) {
        drawn = into;
        into.postDelayed(matured, status.matures - now + 1_000);
      }
    }
    into.addView(heading("4. Finish it"));
    if (ripe || status.matures == 0) {
      into.addView(button("Finish the restore", v -> finish()));
    }
  }

  private void open() {
    Home home = step.home();
    if (home == null) {
      return;
    }
    ClaimRequest request = new ClaimRequest();
    request.home = home;
    request.kit = next;
    request.label = label.trim();
    byte kit = step.kit;
    app.run(
        new Operation<>(
                "Opening the restore at the home…",
                (personal, prompts, refused) -> personal.restore(request, kit, prompts, refused),
                (Posted posted) -> {
                  app.say(
                      "The restore is open. It matures after your kit's delay unless one of your "
                          + "devices answers that it is alive; then finish it here.");
                  shown();
                })
            .refused(
                refused -> {
                  KitStep.refused(app, home, refused);
                  shown();
                }));
  }

  private void finish() {
    Home home = step.known();
    app.run(
        new Operation<>(
                "Reading your personal space back over Tor (several seconds), then your biometric"
                    + " is asked…",
                (personal, prompts, refused) -> personal.restored(prompts, refused),
                (Claimed claimed) -> {
                  app.home();
                  app.say(
                      "Restored. This phone is device " + claimed.device + " of your personal space.");
                })
            .refused(
                refused -> {
                  KitStep.refused(app, home, refused);
                  shown();
                }));
  }
}
