// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.vos.personal;

import android.os.RemoteException;
import team.virto.s4.VosPrompts;

/**
 * One operation of the facility, as {@link PersonalActivity#run} runs it: the screen covered by
 * what it is {@code doing}, its answer given to {@code done}. A refusal is said in a dialog and it
 * cannot be cancelled, unless told otherwise here.
 */
final class Operation<T> {
  /** The call, made off the main thread, prompts lent to it; null when it fills its refusal. */
  interface Call<T> {
    T call(IVosPersonal personal, VosPrompts prompts, Refused refused) throws RemoteException;
  }

  interface Done<T> {
    void done(T result);
  }

  final String doing;
  final Call<T> call;
  final Done<T> done;
  /** Null: said in a dialog. */
  Done<Refused> refused;
  /** Null: no cancel. */
  Call<Void> cancel;
  boolean covered = true;

  Operation(String doing, Call<T> call, Done<T> done) {
    this.doing = doing;
    this.call = call;
    this.done = done;
  }

  /** Its refusal (a cancel's, a decline's) taken by {@code refused}. */
  Operation<T> refused(Done<Refused> refused) {
    this.refused = refused;
    return this;
  }

  /** Cancellable while it runs: {@code cancel}, off the main thread, asks the facility to stop. */
  Operation<T> cancel(Call<Void> cancel) {
    this.cancel = cancel;
    return this;
  }

  /** The screen left visible over a bar at its foot, as a pairing's code is while it waits. */
  Operation<T> uncovered() {
    covered = false;
    return this;
  }
}
