// Copyright (c) 2026 Amazon.com, Inc.
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

#ifndef ELECTRON_SHELL_BROWSER_UI_ELECTRON_WEB_MODAL_DIALOG_HELPER_H_
#define ELECTRON_SHELL_BROWSER_UI_ELECTRON_WEB_MODAL_DIALOG_HELPER_H_

#include "base/observer_list.h"
#include "base/scoped_observation.h"
#include "components/web_modal/web_contents_modal_dialog_host.h"
#include "components/web_modal/web_contents_modal_dialog_manager_delegate.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"
#include "ui/views/widget/widget.h"
#include "ui/views/widget/widget_observer.h"

namespace electron {

// Hosts tab-modal dialogs (web_modal::WebContentsModalDialogManager) for a
// WebContents, positioned against that WebContents' own bounds rather than the
// whole window so that a WebContentsView inside a window gets its dialog over
// its own contents.
class ElectronWebModalDialogHelper
    : public content::WebContentsUserData<ElectronWebModalDialogHelper>,
      public web_modal::WebContentsModalDialogManagerDelegate,
      public web_modal::WebContentsModalDialogHost,
      public content::WebContentsObserver,
      public views::WidgetObserver {
 public:
  ~ElectronWebModalDialogHelper() override;

  // web_modal::WebContentsModalDialogManagerDelegate:
  web_modal::WebContentsModalDialogHost* GetWebContentsModalDialogHost(
      content::WebContents* web_contents) override;
  bool IsWebContentsVisible(content::WebContents* web_contents) override;

  // web_modal::WebContentsModalDialogHost:
  gfx::NativeView GetHostView() const override;
  gfx::Point GetDialogPosition(const gfx::Size& size) override;
  gfx::Size GetMaximumDialogSize() override;
  void AddObserver(web_modal::ModalDialogHostObserver* observer) override;
  void RemoveObserver(web_modal::ModalDialogHostObserver* observer) override;

  // content::WebContentsObserver:
  void WebContentsDestroyed() override;

  // views::WidgetObserver:
  void OnWidgetBoundsChanged(views::Widget* widget,
                             const gfx::Rect& new_bounds) override;
  void OnWidgetDestroying(views::Widget* widget) override;

 private:
  friend class content::WebContentsUserData<ElectronWebModalDialogHelper>;
  explicit ElectronWebModalDialogHelper(content::WebContents* web_contents);

  views::Widget* GetHostWidget() const;

  base::ObserverList<web_modal::ModalDialogHostObserver> observers_;
  base::ScopedObservation<views::Widget, views::WidgetObserver>
      widget_observation_{this};

  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

}  // namespace electron

#endif  // ELECTRON_SHELL_BROWSER_UI_ELECTRON_WEB_MODAL_DIALOG_HELPER_H_
