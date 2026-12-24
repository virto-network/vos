// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.s4.vos;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.os.SystemClock;
import android.util.Log;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** s4's interface, for this app's own processes alone: the sessions, and the UI each is held by. */
final class NodeBinder extends IVosNode.Stub {
  private final VosNode node;
  /** The sessions each UI token opened, closed when its process dies or it releases them. */
  private final Map<IBinder, Set<Long>> held = new HashMap<>();
  /** The token each UI process last held, by its pid. */
  private final Map<Integer, IBinder> tokens = new HashMap<>();
  /** When each session was granted, by the monotonic clock: how long it was open, the logs say. */
  private final Map<Long, Long> grants = new ConcurrentHashMap<>();

  NodeBinder(VosNode node) {
    this.node = node;
  }

  @Override
  public boolean onTransact(int code, Parcel data, Parcel reply, int flags)
      throws RemoteException {
    node.caller();
    return super.onTransact(code, data, reply, flags);
  }

  @Override
  public void hold(IBinder client) {
    int pid = Binder.getCallingPid();
    synchronized (held) {
      if (held.containsKey(client)) {
        return;
      }
      held.put(client, new HashSet<>());
      tokens.put(pid, client);
    }
    try {
      client.linkToDeath(() -> released(client), 0);
    } catch (RemoteException dead) {
      released(client);
    }
  }

  @Override
  public void release(IBinder client) {
    released(client);
  }

  @Override
  public boolean supported() {
    return VosNode.nativeSupported();
  }

  @Override
  public long open(Gateway gateway, Refusal refused) {
    long session = VosNode.nativeOpenSession(gateway, refused);
    if (session != 0 && !opened(session)) {
      VosNode.nativeClose(session);
      refused.code = ErrorCode.NO_SESSION;
      refused.message = "the app let go of the facility as this session opened";
      return 0;
    }
    return session;
  }

  @Override
  public boolean granted(long session, Refusal refused) {
    grants.put(session, SystemClock.elapsedRealtime());
    Log.i(VosNode.TAG, "session granted");
    return VosNode.nativeGranted(session, refused);
  }

  @Override
  public void close(long session) {
    grants.remove(session);
    closed(session);
    VosNode.nativeClose(session);
  }

  @Override
  public Enrolled enroll(
      long session, EnrollRequest request, IVosPrompts prompts, Refusal refused) {
    return VosNode.nativeEnroll(session, request, prompts, refused);
  }

  @Override
  public SignedIn signIn(
      long session, SignInRequest request, IVosPrompts prompts, Refusal refused) {
    Announced announced = Announced.announced(prompts, "sign-in", grants.get(session));
    SignedIn signed = VosNode.nativeSignIn(session, request, announced, refused);
    Log.i(
        VosNode.TAG,
        signed == null
            ? "sign-in refused: " + refused.code + Announced.at(announced)
            : "sign-in done: proved in " + signed.provingMs + " ms" + Announced.at(announced));
    return signed;
  }

  @Override
  public Paid pay(long session, PayRequest request, IVosPrompts prompts, Refusal refused) {
    Announced announced = Announced.announced(prompts, "payment", grants.get(session));
    Paid paid = VosNode.nativePay(session, request, announced, refused);
    Log.i(
        VosNode.TAG,
        paid == null
            ? "payment refused: " + refused.code + Announced.at(announced)
            : "payment done: proved in " + paid.provingMs + " ms" + Announced.at(announced));
    return paid;
  }

  @Override
  public boolean refresh(long session, Refusal refused) {
    return VosNode.nativeRefresh(session, refused);
  }

  @Override
  public void foreground(boolean foreground) {
    VosNode.nativeForeground(foreground, new Refusal());
  }

  @Override
  public EnrolledSpace[] enrollments(Refusal refused) {
    return VosNode.nativeEnrollments(EnrolledSpace.class, refused);
  }

  @Override
  public JobRun[] runs(Refusal refused) {
    return node.runs(refused);
  }

  @Override
  public Carriage screens(StreamTarget gateway, ParcelFileDescriptor end, Refusal refused) {
    if (end == null) {
      refused.code = ErrorCode.ARGUMENTS;
      refused.message = "the screens need the UI's end of a socket pair";
      return null;
    }
    // The light node owns the descriptor from here, and closes it with the session.
    return VosNode.nativeScreens(gateway, end.detachFd(), refused);
  }

  @Override
  public boolean clearnet(byte[] hostKey, Refusal refused) {
    return VosNode.nativeClearnet(hostKey, refused);
  }

  /**
   * The session {@code session} opened by the calling process, closed with its token: false when
   * that was released meanwhile, and nothing would close it.
   */
  private boolean opened(long session) {
    synchronized (held) {
      Set<Long> sessions = held.get(tokens.get(Binder.getCallingPid()));
      return sessions != null && sessions.add(session);
    }
  }

  private void closed(long session) {
    synchronized (held) {
      for (Set<Long> sessions : held.values()) {
        sessions.remove(session);
      }
    }
  }

  /** Every session {@code token}'s process opened, closed; the token watched no more. */
  private void released(IBinder token) {
    Set<Long> sessions;
    synchronized (held) {
      sessions = held.remove(token);
      tokens.values().remove(token);
    }
    if (sessions == null || sessions.isEmpty()) {
      return;
    }
    grants.keySet().removeAll(sessions);
    long[] closing = new long[sessions.size()];
    int at = 0;
    for (long session : sessions) {
      closing[at++] = session;
    }
    Log.i(VosNode.TAG, "closing " + closing.length + " sessions of a released UI");
    VosNode.nativeCloseAll(closing, new Refusal());
  }
}
