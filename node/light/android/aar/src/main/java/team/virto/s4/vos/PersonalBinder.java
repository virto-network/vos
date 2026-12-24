// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.s4.vos;

import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import team.virto.vos.personal.ClaimRequest;
import team.virto.vos.personal.Claimed;
import team.virto.vos.personal.Device;
import team.virto.vos.personal.Home;
import team.virto.vos.personal.IVosPersonal;
import team.virto.vos.personal.IVosWatcher;
import team.virto.vos.personal.KitView;
import team.virto.vos.personal.Membership;
import team.virto.vos.personal.Notice;
import team.virto.vos.personal.PairCode;
import team.virto.vos.personal.Paired;
import team.virto.vos.personal.PersonalStatus;
import team.virto.vos.personal.Posted;
import team.virto.vos.personal.Refused;
import team.virto.vos.personal.Synced;

/** The facility's own interface, for this app's own processes alone. */
final class PersonalBinder extends IVosPersonal.Stub {
  private final VosNode node;
  /** The personal space's screens, told each pass's end; null: none. */
  private volatile IVosWatcher watcher;
  /** The token of the UI whose screen has the kit's sitting open, watched for its death. */
  private IBinder sitting;
  private final IBinder.DeathRecipient sittingDied = VosNode::nativeKitForget;

  PersonalBinder(VosNode node) {
    this.node = node;
  }

  /** A personal pass ended: the screens are told. */
  void passed() {
    IVosWatcher watching = watcher;
    if (watching != null) {
      try {
        watching.passed();
      } catch (RemoteException gone) {
        watcher = null;
      }
    }
  }

  @Override
  public boolean onTransact(int code, Parcel data, Parcel reply, int flags)
      throws RemoteException {
    node.caller();
    return super.onTransact(code, data, reply, flags);
  }

  @Override
  public Synced sync(Refused refused) {
    return node.sync(refused);
  }

  @Override
  public Synced syncPersonal(Refused refused) {
    return node.syncPersonal(refused);
  }

  @Override
  public boolean bridges(String[] lines, Refused refused) {
    return VosNode.nativeBridges(lines, refused);
  }

  @Override
  public boolean bootstrap(Refused refused) {
    return VosNode.nativeBootstrap(refused);
  }

  @Override
  public boolean optOut(byte[] space, boolean optedOut, Refused refused) {
    return VosNode.nativeOptOut(space, optedOut, refused);
  }

  @Override
  public PersonalStatus status(Refused refused) {
    return VosNode.nativeStatus(refused);
  }

  @Override
  public Claimed claim(ClaimRequest request, IVosPrompts prompts, Refused refused) {
    return Announced.flow("claim", prompts, refused, logged -> VosNode.nativeClaim(request, logged, refused));
  }

  @Override
  public PairCode pairOffer(IVosPrompts prompts, Refused refused) {
    return VosNode.nativePairOffer(prompts, refused);
  }

  @Override
  public Paired pairAwait(IVosPrompts prompts, Refused refused) {
    return Announced.flow("pair await", prompts, refused, logged -> VosNode.nativePairAwait(logged, refused));
  }

  @Override
  public void pairCancel() {
    VosNode.nativePairCancel(new Refused());
  }

  @Override
  public Paired pairJoin(byte[] code, String label, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "pair join",
        prompts,
        refused,
        logged -> VosNode.nativePairJoin(code, label, logged, refused));
  }

  @Override
  public Membership[] memberships(Refused refused) {
    return VosNode.nativeMemberships(Membership.class, refused);
  }

  @Override
  public boolean enrollDevice(Membership membership, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "enroll device",
        prompts,
        refused,
        logged -> VosNode.nativeEnrollDevice(membership, logged, refused));
  }

  @Override
  public boolean confirmDevice(Membership membership, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "confirm device",
        prompts,
        refused,
        logged -> VosNode.nativeConfirmDevice(membership, logged, refused));
  }

  @Override
  public boolean dropEnrollment(Membership membership, Refused refused) {
    return VosNode.nativeDropEnrollment(membership, refused);
  }

  @Override
  public int revoke(long device, IVosPrompts prompts, Refused refused) {
    return Announced.flow("revoke", prompts, refused, logged -> VosNode.nativeRevoke(device, logged, refused));
  }

  @Override
  public Device[] devices(Refused refused) {
    return VosNode.nativeDevices(Device.class, refused);
  }

  @Override
  public Notice[] operations(Refused refused) {
    return VosNode.nativeOperations(Notice.class, refused);
  }

  @Override
  public Posted remove(long device, IVosPrompts prompts, Refused refused) {
    return Announced.flow("remove", prompts, refused, logged -> VosNode.nativeRemove(device, logged, refused));
  }

  @Override
  public Posted veto(long index, IVosPrompts prompts, Refused refused) {
    return Announced.flow("veto", prompts, refused, logged -> VosNode.nativeVeto(index, logged, refused));
  }

  @Override
  public Posted cosign(long index, IVosPrompts prompts, Refused refused) {
    return Announced.flow("cosign", prompts, refused, logged -> VosNode.nativeCosign(index, logged, refused));
  }

  @Override
  public Posted resolve(long index, boolean upheld, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "resolve",
        prompts,
        refused,
        logged -> VosNode.nativeResolve(index, upheld, logged, refused));
  }

  @Override
  public Posted rotateKit(byte kit, IVosPrompts prompts, Refused refused) {
    return Announced.flow("rotate kit", prompts, refused, logged -> VosNode.nativeRotateKit(kit, logged, refused));
  }

  @Override
  public Posted replaceAdmin(byte kit, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "replace admin",
        prompts,
        refused,
        logged -> VosNode.nativeReplaceAdmin(kit, logged, refused));
  }

  @Override
  public byte[] adminOffer(IVosPrompts prompts, Refused refused) {
    return Announced.flow("admin offer", prompts, refused, logged -> VosNode.nativeAdminOffer(logged, refused));
  }

  @Override
  public Posted replaceAdminOf(byte[] code, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "replace admin of",
        prompts,
        refused,
        logged -> VosNode.nativeReplaceAdminOf(code, logged, refused));
  }

  @Override
  public Posted regroup(IVosPrompts prompts, Refused refused) {
    return Announced.flow("regroup", prompts, refused, logged -> VosNode.nativeRegroup(logged, refused));
  }

  @Override
  public boolean update(IVosPrompts prompts, Refused refused) {
    return Announced.flow("update", prompts, refused, logged -> VosNode.nativeUpdate(logged, refused));
  }

  @Override
  public boolean leave(IVosPrompts prompts, Refused refused) {
    return Announced.flow("leave", prompts, refused, logged -> VosNode.nativeLeave(logged, refused));
  }

  @Override
  public int commitRemovals(IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "commit removals",
        prompts,
        refused,
        logged -> VosNode.nativeCommitRemovals(logged, refused));
  }

  @Override
  public void kitHold(IBinder token) {
    VosNode.nativeKitHold();
    synchronized (sittingDied) {
      unwatchSitting();
      try {
        // The UI's process gone, the kit it entered goes with it.
        token.linkToDeath(sittingDied, 0);
        sitting = token;
      } catch (RemoteException dead) {
        VosNode.nativeKitForget();
      }
    }
  }

  @Override
  public void kitForget() {
    VosNode.nativeKitForget();
    synchronized (sittingDied) {
      unwatchSitting();
    }
  }

  private void unwatchSitting() {
    if (sitting != null) {
      sitting.unlinkToDeath(sittingDied, 0);
      sitting = null;
    }
  }

  @Override
  public void watch(IVosWatcher watching) {
    watcher = watching;
  }

  @Override
  public Posted restore(ClaimRequest request, byte old, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "restore",
        prompts,
        refused,
        logged -> VosNode.nativeRestore(request, old, logged, refused));
  }

  @Override
  public KitView kitView(Home home, byte kit, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "kit view",
        prompts,
        refused,
        logged -> VosNode.nativeKitView(home, kit, logged, refused));
  }

  @Override
  public Posted removeByKit(
      Home home, byte kit, long device, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "remove by kit",
        prompts,
        refused,
        logged -> VosNode.nativeRemoveByKit(home, kit, device, logged, refused));
  }

  @Override
  public Posted resolveByKit(
      Home home, byte kit, long index, boolean upheld, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "resolve by kit",
        prompts,
        refused,
        logged -> VosNode.nativeResolveByKit(home, kit, index, upheld, logged, refused));
  }

  @Override
  public Claimed restored(IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "restore finish",
        prompts,
        refused,
        logged -> VosNode.nativeRestored(logged, refused));
  }

  @Override
  public Claimed moveHome(Home home, byte kit, IVosPrompts prompts, Refused refused) {
    return Announced.flow(
        "move home",
        prompts,
        refused,
        logged -> VosNode.nativeMoveHome(home, kit, logged, refused));
  }
}
