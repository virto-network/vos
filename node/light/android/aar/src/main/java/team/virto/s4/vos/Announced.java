// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.s4.vos;

import android.os.RemoteException;
import android.os.SystemClock;
import android.util.Log;
import team.virto.vos.personal.Refused;

/**
 * The UI's prompts, saying when a key was used (the proof starts then, with nothing more asked of
 * the UI), passing on the stages the operation reports, and logging each stage of a sign-in, a
 * payment or a personal flow with the milliseconds since it was asked: the form shown and
 * answered, each key asked and answered, the flow's stages (proving, sending, …), then done. A
 * late form is the reads before it; a gap from the form's answer to the key's ask is the node's
 * time read. Nothing of the form's values or the key's output is logged.
 */
final class Announced extends IVosPrompts.Stub {
  private final IVosPrompts prompts;
  private final String what;
  private final long start = SystemClock.elapsedRealtime();
  /** The last stage's time, since the start. */
  private volatile long last;

  Announced(IVosPrompts prompts, String what, Long granted) {
    this.prompts = prompts;
    this.what = what;
    Log.i(
        VosNode.TAG,
        what
            + " started"
            + (granted == null ? "" : ", the session open " + (start - granted) + " ms"));
  }

  private void mark(String stage) {
    long now = SystemClock.elapsedRealtime() - start;
    Log.i(VosNode.TAG, what + " " + stage + " at +" + now + " ms (+" + (now - last) + ")");
    last = now;
  }

  /** The end's time, for the done or refused line. */
  static String at(Announced announced) {
    if (announced == null) {
      return "";
    }
    long now = SystemClock.elapsedRealtime() - announced.start;
    return " at +" + now + " ms (+" + (now - announced.last) + " since the last stage)";
  }

  @Override
  public Answer confirm(Form form) throws RemoteException {
    mark("form shown");
    Answer answer = prompts.confirm(form);
    mark("form answered");
    return answer;
  }

  @Override
  public KeyResult createKey(byte kind) throws RemoteException {
    mark("key made: asked");
    KeyResult result = prompts.createKey(kind);
    mark("key made: answered");
    return result;
  }

  @Override
  public void stage(String stage) throws RemoteException {
    mark(stage);
    prompts.stage(stage);
  }

  @Override
  public KeyResult signKey(byte kind, byte[] key, byte[] message) throws RemoteException {
    mark("key signs: asked");
    KeyResult result = prompts.signKey(kind, key, message);
    mark("key signs: answered");
    return result;
  }

  @Override
  public KeyResult evaluateKey(byte kind, byte[] key, byte[] input) throws RemoteException {
    mark("key asked");
    KeyResult result = prompts.evaluateKey(kind, key, input);
    mark("key answered");
    if (result != null && result.status == KeyStatus.DONE
        && (kind == VosNode.KEYSTORE || kind == VosNode.SECURITY_KEY)) {
      Log.i(VosNode.TAG, "proof started");
    }
    return result;
  }

  static Announced announced(IVosPrompts prompts, String what, Long granted) {
    return prompts == null ? null : new Announced(prompts, what, granted);
  }

  /** An onion's address, which the log names no more than as "….onion". */
  private static final String ONION = "[a-z2-7]{56}\\.onion";

  /** A personal flow's call of the library, given the prompts it is lent. */
  interface Flow<T> {
    T call(IVosPrompts prompts);
  }

  /**
   * A personal flow, logged as a sign-in is: started, each form, key and stage with its time, then
   * done or refused (its kind and detail, no secret in either).
   */
  static <T> T flow(String what, IVosPrompts prompts, Refused refused, Flow<T> flow) {
    Announced announced = announced(prompts, what, null);
    T result = flow.call(announced);
    Log.i(
        VosNode.TAG,
        (refused.why == 0
                ? what + " done"
                : what
                    + " refused: "
                    + refused.why
                    + (refused.detail == null || refused.detail.isEmpty()
                        ? ""
                        : " (" + refused.detail.replaceAll(ONION, "….onion") + ")"))
            + Announced.at(announced));
    return result;
  }
}
