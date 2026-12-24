// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

package team.virto.vos.personal;

import android.graphics.Typeface;
import android.os.Build;
import android.os.RemoteException;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.TextView;
import team.virto.s4.VosPrompts;

/**
 * One screen of the personal space: its views, built anew on each {@link #redraw}, and the
 * operations it starts through its {@link PersonalActivity}.
 */
abstract class Screen {
  final PersonalActivity app;
  private LinearLayout into;

  Screen(PersonalActivity app) {
    this.app = app;
  }

  abstract String title();

  /** The screen's views, into {@code into}. */
  abstract void build(LinearLayout into);

  /** Shown: load what it shows. */
  void shown() {}

  /** Left, or the activity paused: release what it holds (the camera). */
  void left() {}

  /** The activity resumed with this screen shown. */
  void resumed() {}

  /** A permission the screen asked for was answered. */
  void permitted(boolean granted) {}

  /** The app came back to the foreground with this screen shown. */
  void started() {}

  /** Gone for good: closed, or the screens under it left; not when one opens over it. */
  void closed() {}

  /** A background pass of the personal space ended: read again what it may have changed. */
  void passed() {}

  final void attach(LinearLayout into) {
    this.into = into;
    into.removeAllViews();
    build(into);
  }

  /** Build the screen anew, if it is the one shown. */
  final void redraw() {
    if (into != null && app.showing(this)) {
      attach(into);
    }
  }

  // ----- operations more than one screen runs -----

  /** What {@code membership} waits for, done: its new device enrolled, or this phone confirmed. */
  static boolean finish(
      IVosPersonal personal, Membership membership, VosPrompts prompts, Refused refused)
      throws RemoteException {
    return membership.owed == Owed.ENROLL
        ? personal.enrollDevice(membership, prompts, refused)
        : personal.confirmDevice(membership, prompts, refused);
  }

  /** This phone's commit, {@code then} once it is made. */
  final void commit(String doing, Runnable then) {
    app.run(
        doing,
        (personal, prompts, refused) -> personal.update(prompts, refused) ? Boolean.TRUE : null,
        done -> {
          app.say("Committed.");
          then.run();
        });
  }

  // ----- views -----

  final TextView heading(String text) {
    TextView view = text(text);
    view.setTextSize(18);
    view.setTypeface(Typeface.DEFAULT_BOLD);
    view.setPadding(0, app.dp(16), 0, app.dp(4));
    return view;
  }

  final TextView text(String text) {
    TextView view = new TextView(app);
    view.setText(text);
    view.setTextSize(15);
    view.setTextIsSelectable(true);
    view.setPadding(0, app.dp(4), 0, app.dp(4));
    return view;
  }

  final TextView mono(String text) {
    TextView view = text(text);
    view.setTypeface(Typeface.MONOSPACE);
    view.setTextSize(13);
    return view;
  }

  /** A warning, set apart. */
  final TextView warning(String text) {
    TextView view = text(text);
    view.setTextColor(0xFFFFB74D);
    view.setTypeface(Typeface.DEFAULT_BOLD);
    return view;
  }

  final Button button(String label, View.OnClickListener click) {
    Button button = new Button(app);
    button.setText(label);
    button.setAllCaps(false);
    button.setOnClickListener(click);
    return button;
  }

  /** A row of buttons, sharing its width. */
  final LinearLayout buttons(Button... buttons) {
    LinearLayout row = new LinearLayout(app);
    row.setOrientation(LinearLayout.HORIZONTAL);
    for (Button button : buttons) {
      row.addView(
          button, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
    }
    return row;
  }

  /** Where a field's text is kept, so the screen built anew shows it again. */
  interface Keep {
    void keep(String text);
  }

  /** {@code field}, its text kept by {@code keep} as it changes. */
  static EditText kept(EditText field, Keep keep) {
    field.addTextChangedListener(
        new TextWatcher() {
          @Override
          public void beforeTextChanged(CharSequence text, int start, int count, int after) {}

          @Override
          public void onTextChanged(CharSequence text, int start, int before, int count) {}

          @Override
          public void afterTextChanged(Editable text) {
            keep.keep(text.toString());
          }
        });
    return field;
  }

  /**
   * A text field: no suggestions offered, nothing of it learned by the keyboard (a pairing code is
   * a bearer secret; a home's code and a label are kept out of the keyboard's history too).
   */
  final EditText field(String hint, String value, boolean lines) {
    EditText field = new EditText(app);
    field.setHint(hint);
    field.setText(value);
    field.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
    int type =
        InputType.TYPE_CLASS_TEXT
            | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;
    if (lines) {
      type |= InputType.TYPE_TEXT_FLAG_MULTI_LINE;
      field.setMinLines(3);
    } else {
      field.setSingleLine(true);
    }
    field.setInputType(type);
    noAutofill(field);
    return field;
  }

  /** A field no autofill service reads or fills: a kit's words, a check word, a pairing code. */
  static void noAutofill(EditText field) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
    }
  }

  interface KeepKind {
    void keep(byte kind);
  }

  /** A choice of kit kind, the phrase first, kept by {@code keep} as it changes. */
  static final class KitChoice {
    final RadioGroup group;
    private final RadioButton phrase;

    KitChoice(Screen screen, byte initial, KeepKind keep) {
      group = new RadioGroup(screen.app);
      phrase = new RadioButton(screen.app);
      phrase.setText("A recovery phrase: 24 words you write down");
      phrase.setId(View.generateViewId());
      RadioButton key = new RadioButton(screen.app);
      key.setText(
          "A separate hardware security key (FIDO2, plugged in by USB or held to NFC, with its"
              + " PIN), not this phone's own: its card you write down");
      key.setId(View.generateViewId());
      group.addView(phrase);
      group.addView(key);
      group.check(initial == KitKind.SECURITY_KEY ? key.getId() : phrase.getId());
      group.setOnCheckedChangeListener((g, id) -> keep.keep(kind()));
    }

    byte kind() {
      return group.getCheckedRadioButtonId() == phrase.getId()
          ? KitKind.PHRASE
          : KitKind.SECURITY_KEY;
    }
  }

  /** A home's code: its scan first, then the field it may be pasted into, and what it names. */
  final class HomeField {
    final EditText code;
    private final TextView named;

    HomeField(LinearLayout into, String value, Keep keep) {
      code = kept(field("Or paste the home's code (" + Codes.HOME + "…)", value, true), keep);
      named = mono("");
      into.addView(buttons(button("Scan the home's code", v -> app.scan(text -> set(text)))));
      into.addView(code);
      into.addView(buttons(button("Check", v -> show())));
      into.addView(named);
      show();
    }

    private void set(String text) {
      code.setText(text);
      show();
    }

    private void show() {
      String text = code.getText().toString();
      if (text.trim().isEmpty()) {
        named.setText("");
        return;
      }
      Home home = Codes.home(text);
      named.setText(
          home == null
              ? "This is not a home's code."
              : "Home " + Codes.lowerHex(home.handle) + "\n" + home.onions.length + " onion(s)");
    }

    /** The home named, or null after saying why. */
    Home home() {
      Home home = Codes.home(code.getText().toString());
      if (home == null) {
        app.say("Scan or paste the home's code first.");
      }
      return home;
    }
  }
}
