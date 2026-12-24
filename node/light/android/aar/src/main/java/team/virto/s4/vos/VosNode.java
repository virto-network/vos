// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.s4.vos;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.BatteryManager;
import android.os.Binder;
import android.os.Build;
import android.os.PowerManager;
import android.os.Process;
import android.util.Log;
import java.io.File;
import team.virto.vos.personal.ClaimRequest;
import team.virto.vos.personal.Claimed;
import team.virto.vos.personal.Device;
import team.virto.vos.personal.Home;
import team.virto.vos.personal.IVosPersonal;
import team.virto.vos.personal.KitView;
import team.virto.vos.personal.Membership;
import team.virto.vos.personal.Notice;
import team.virto.vos.personal.PairCode;
import team.virto.vos.personal.Paired;
import team.virto.vos.personal.PersonalStatus;
import team.virto.vos.personal.Posted;
import team.virto.vos.personal.Refused;
import team.virto.vos.personal.Synced;

/**
 * The VOS facility in the app's own {@code :vos} process: {@code libvos_facility.so}, opened once
 * for the process, and the two interfaces it serves: s4's {@link IVosNode}, which s4's client
 * calls, and the facility's own {@link IVosPersonal}, which its screens call. The prover's
 * memory, the secrets a proof takes and the gateway connections stay in this process, so the UI's
 * death touches no proof or sync, and this process's death leaves the UI running.
 *
 * <p>Any component of this process reaches the facility through {@link #get}: the bound {@link
 * VosNodeService} the UI calls, and the background job ({@link SyncWorker}), which runs {@link
 * #sync} here with no UI at all. Opening the facility schedules the job.
 *
 * <p>The store is in the app's credential-encrypted storage ({@code getNoBackupFilesDir}), which
 * Android opens at the first unlock after boot and keeps open while the screen is locked: the job
 * runs on what the store holds and no key behind a prompt. The app is not direct-boot aware, so no
 * job runs before that first unlock.
 *
 * <p>Every request leaves over Tor: one Tor runtime for the process, its state in {@code
 * files/tor} (outside every backup, as all of {@code files} is), dormant while the app is in the
 * background and woken around each job.
 */
public final class VosNode {
  /** The facility's library. */
  static final String LIBRARY = "vos_facility";

  static final String TAG = "vos.node";
  static final int KEYSTORE = 1;
  static final int SECURITY_KEY = 2;
  /** The battery level at or below which, unplugged, the device saves power. */
  private static final int LOW_BATTERY_PERCENT = 20;

  private static VosNode node;

  private final Context context;
  /** The uid each transaction of the two interfaces comes from. */
  private final Callers callers;
  private final NodeBinder binder = new NodeBinder(this);
  private final PersonalBinder personal = new PersonalBinder(this);

  /** The process's facility, opened on first use. */
  public static synchronized VosNode get(Context context) {
    if (node == null) {
      node = new VosNode(context.getApplicationContext());
    }
    return node;
  }

  private VosNode(Context context) {
    this.context = context;
    this.callers = Binder::getCallingUid;
    System.loadLibrary(LIBRARY);
    File store = new File(context.getNoBackupFilesDir(), "credentials");
    File tor = new File(context.getFilesDir(), "tor");
    if (!nativeOpen(
        store.getAbsolutePath(), tor.getAbsolutePath(), VosNode.class.getClassLoader(), this)) {
      throw new IllegalStateException("the VOS facility did not open");
    }
    Refusal refused = new Refusal();
    EnrolledSpace[] kept = nativeEnrollments(EnrolledSpace.class, refused);
    // A store that does not read is said, not thrown: the facility still
    // serves what does not need it, and the UI hears why the rest refuse.
    Log.i(
        TAG,
        "store opened: "
            + (kept == null ? "unreadable (" + refused.message + ")" : kept.length + " enrollments"));
    nativeWarm(thrifty());
    Background.schedule(context);
  }

  /** s4's interface, as this process serves it. */
  IVosNode binder() {
    return binder;
  }

  /** The facility's own interface, as this process serves it. */
  IVosPersonal personal() {
    return personal;
  }

  /**
   * A facility that opened nothing, its transactions' uid read from {@code callers} as well as
   * from Binder: a test's way to refuse more, never fewer.
   */
  VosNode(Callers callers) {
    this.context = null;
    this.callers = callers;
  }

  /** Where a transaction's uid is read. */
  interface Callers {
    int uid();
  }

  /**
   * Only this app's own processes are served: each interface's every transaction, whatever its
   * code, refused before its dispatch when it comes from another uid.
   */
  void caller() {
    if (Binder.getCallingUid() != Process.myUid() || callers.uid() != Process.myUid()) {
      throw new SecurityException("the VOS facility serves this app alone");
    }
  }

  /**
   * One pass of the facility's sync: the background job's, in this process, whoever asked for it,
   * its notices posted ({@link Notices}). Null when it refuses, {@code refused} then filled.
   */
  public Synced sync(Refused refused) {
    Log.i(TAG, "sync started");
    Synced synced = nativeSync(refused);
    if (synced == null) {
      Log.i(TAG, "sync refused: " + refused.detail);
      return null;
    }
    Log.i(
        TAG,
        "sync done: "
            + synced.synced
            + " of "
            + synced.enrollments
            + " synced, "
            + synced.failed
            + " failed"
            + why(synced));
    Notices.post(context, synced);
    return synced;
  }

  /** Why a sync's failures failed, after a colon; nothing when none did. */
  private static String why(Synced synced) {
    return synced.failures == null || synced.failures.isEmpty() ? "" : ": " + synced.failures;
  }

  /**
   * One pass of the personal space's job: its own schedule, its own isolation group, its notices
   * posted. Null when it refuses, {@code refused} then filled.
   */
  public Synced syncPersonal(Refused refused) {
    Log.i(TAG, "personal sync started");
    Synced synced = nativeSyncPersonal(refused);
    if (synced == null) {
      Log.i(TAG, "personal sync refused: " + refused.detail);
      return null;
    }
    Log.i(TAG, "personal sync done: " + synced.failed + " failed" + why(synced));
    Notices.post(context, synced);
    personal.passed();
    return synced;
  }

  /** Bootstrap Tor now: false when it refuses, {@code refused} naming why. */
  public boolean bootstrap(Refused refused) {
    return nativeBootstrap(refused);
  }

  /** The background job's last runs, the latest last; null when refused. */
  public JobRun[] runs(Refusal refused) {
    return nativeRuns(JobRun.class, refused);
  }

  /** The secret sources' kinds this device offers, as a mask: called by the library. */
  int kinds() {
    if (Build.VERSION.SDK_INT < 30) {
      return 0;
    }
    PackageManager packages = context.getPackageManager();
    boolean securityKeyReachable =
        packages.hasSystemFeature(PackageManager.FEATURE_USB_HOST)
            || packages.hasSystemFeature(PackageManager.FEATURE_NFC);
    return KEYSTORE | (securityKeyReachable ? SECURITY_KEY : 0);
  }

  /**
   * Whether the device saves power: its power-save mode, or a low battery not charging. The
   * facility then computes no kernel's program when it opens; enrollment and a grant still do.
   */
  private boolean thrifty() {
    PowerManager power = context.getSystemService(PowerManager.class);
    if (power != null && power.isPowerSaveMode()) {
      return true;
    }
    BatteryManager battery = context.getSystemService(BatteryManager.class);
    if (battery == null || battery.isCharging()) {
      return false;
    }
    int percent = battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY);
    return percent > 0 && percent <= LOW_BATTERY_PERCENT;
  }

  static native boolean nativeOpen(
      String store, String tor, ClassLoader loader, VosNode device);

  static native boolean nativeSupported();

  static native void nativeWarm(boolean thrifty);

  static native long nativeOpenSession(Gateway gateway, Refusal refused);

  static native boolean nativeGranted(long session, Refusal refused);

  static native void nativeClose(long session);

  static native Enrolled nativeEnroll(
      long session, EnrollRequest request, IVosPrompts prompts, Refusal refused);

  static native SignedIn nativeSignIn(
      long session, SignInRequest request, IVosPrompts prompts, Refusal refused);

  static native Paid nativePay(
      long session, PayRequest request, IVosPrompts prompts, Refusal refused);

  static native boolean nativeRefresh(long session, Refusal refused);

  static native Synced nativeSync(Refused refused);

  static native EnrolledSpace[] nativeEnrollments(
      Class<EnrolledSpace> element, Refusal refused);

  static native JobRun[] nativeRuns(Class<JobRun> element, Refusal refused);

  static native Carriage nativeScreens(
      StreamTarget gateway, int descriptor, Refusal refused);

  static native boolean nativeClearnet(byte[] hostKey, Refusal refused);

  static native Synced nativeSyncPersonal(Refused refused);

  static native boolean nativeForeground(boolean foreground, Refusal refused);

  static native boolean nativeCloseAll(long[] sessions, Refusal refused);

  static native boolean nativeBridges(String[] lines, Refused refused);

  static native boolean nativeBootstrap(Refused refused);

  static native boolean nativeOptOut(byte[] space, boolean optedOut, Refused refused);

  static native Claimed nativeClaim(
      ClaimRequest request, IVosPrompts prompts, Refused refused);

  static native PairCode nativePairOffer(IVosPrompts prompts, Refused refused);

  static native Paired nativePairAwait(IVosPrompts prompts, Refused refused);

  static native boolean nativePairCancel(Refused refused);

  static native Paired nativePairJoin(
      byte[] code, String label, IVosPrompts prompts, Refused refused);

  static native Membership[] nativeMemberships(Class<Membership> element, Refused refused);

  static native boolean nativeEnrollDevice(
      Membership membership, IVosPrompts prompts, Refused refused);

  static native boolean nativeConfirmDevice(
      Membership membership, IVosPrompts prompts, Refused refused);

  static native boolean nativeDropEnrollment(Membership membership, Refused refused);

  static native int nativeRevoke(long device, IVosPrompts prompts, Refused refused);

  static native Device[] nativeDevices(Class<Device> element, Refused refused);

  static native Notice[] nativeOperations(Class<Notice> element, Refused refused);

  static native Posted nativeRemove(long device, IVosPrompts prompts, Refused refused);

  static native Posted nativeVeto(long index, IVosPrompts prompts, Refused refused);

  static native Posted nativeCosign(long index, IVosPrompts prompts, Refused refused);

  static native Posted nativeResolve(
      long index, boolean upheld, IVosPrompts prompts, Refused refused);

  static native Posted nativeRotateKit(byte kit, IVosPrompts prompts, Refused refused);

  static native Posted nativeReplaceAdmin(byte kit, IVosPrompts prompts, Refused refused);

  static native byte[] nativeAdminOffer(IVosPrompts prompts, Refused refused);

  static native Posted nativeReplaceAdminOf(
      byte[] code, IVosPrompts prompts, Refused refused);

  static native Posted nativeRegroup(IVosPrompts prompts, Refused refused);

  static native KitView nativeKitView(
      Home home, byte kit, IVosPrompts prompts, Refused refused);

  static native Posted nativeRemoveByKit(
      Home home, byte kit, long device, IVosPrompts prompts, Refused refused);

  static native Posted nativeResolveByKit(Home home,
      byte kit,
      long index,
      boolean upheld,
      IVosPrompts prompts,
      Refused refused);

  static native boolean nativeUpdate(IVosPrompts prompts, Refused refused);

  static native boolean nativeLeave(IVosPrompts prompts, Refused refused);

  static native int nativeCommitRemovals(IVosPrompts prompts, Refused refused);

  static native void nativeKitHold();

  static native void nativeKitForget();

  static native Posted nativeRestore(
      ClaimRequest request, byte old, IVosPrompts prompts, Refused refused);

  static native Claimed nativeRestored(IVosPrompts prompts, Refused refused);

  static native Claimed nativeMoveHome(
      Home home, byte kit, IVosPrompts prompts, Refused refused);

  static native PersonalStatus nativeStatus(Refused refused);
}
