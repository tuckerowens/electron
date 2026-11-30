// Copyright (c) 2026 Amazon.com, Inc.
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

#include "shell/browser/ui/electron_web_modal_dialog_helper.h"

#include "components/web_modal/web_contents_modal_dialog_manager.h"
#include "content/public/browser/visibility.h"
#include "content/public/browser/web_contents.h"
#include "ui/gfx/geometry/point.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/size.h"

namespace electron {

ElectronWebModalDialogHelper::ElectronWebModalDialogHelper(
    content::WebContents* web_contents)
    : content::WebContentsUserData<ElectronWebModalDialogHelper>(*web_contents),
      content::WebContentsObserver(web_contents) {
  web_modal::WebContentsModalDialogManager::CreateForWebContents(web_contents);
  web_modal::WebContentsModalDialogManager::FromWebContents(web_contents)
      ->SetDelegate(this);
}

ElectronWebModalDialogHelper::~ElectronWebModalDialogHelper() {
  for (auto& observer : observers_) {
    observer.OnHostDestroying();
  }
}

web_modal::WebContentsModalDialogHost*
ElectronWebModalDialogHelper::GetWebContentsModalDialogHost(
    content::WebContents* web_contents) {
  // Only follows the window the dialog was first shown in, not a
  // WebContents that later moves to another window.
  if (!widget_observation_.IsObserving()) {
    if (auto* widget = GetHostWidget()) {
      widget_observation_.Observe(widget);
    }
  }
  return this;
}

bool ElectronWebModalDialogHelper::IsWebContentsVisible(
    content::WebContents* web_contents) {
  return web_contents->GetVisibility() != content::Visibility::HIDDEN;
}

gfx::NativeView ElectronWebModalDialogHelper::GetHostView() const {
  auto* widget = GetHostWidget();
  return widget ? widget->GetNativeView() : gfx::NativeView();
}

gfx::Point ElectronWebModalDialogHelper::GetDialogPosition(
    const gfx::Size& size) {
  auto* widget = GetHostWidget();
  if (!widget) {
    return gfx::Point();
  }
  const gfx::Rect host = widget->GetClientAreaBoundsInScreen();
  const gfx::Rect contents = GetWebContents().GetContainerBounds();
  return gfx::Point(
      contents.x() - host.x() + (contents.width() - size.width()) / 2,
      contents.y() - host.y());
}

gfx::Size ElectronWebModalDialogHelper::GetMaximumDialogSize() {
  return GetWebContents().GetContainerBounds().size();
}

void ElectronWebModalDialogHelper::AddObserver(
    web_modal::ModalDialogHostObserver* observer) {
  observers_.AddObserver(observer);
}

void ElectronWebModalDialogHelper::RemoveObserver(
    web_modal::ModalDialogHostObserver* observer) {
  observers_.RemoveObserver(observer);
}

void ElectronWebModalDialogHelper::WebContentsDestroyed() {
  // The manager is user data of the same WebContents and may be destroyed
  // after this object, so stop it from calling back into us.
  web_modal::WebContentsModalDialogManager::FromWebContents(web_contents())
      ->SetDelegate(nullptr);
}

void ElectronWebModalDialogHelper::OnWidgetBoundsChanged(
    views::Widget* widget,
    const gfx::Rect& new_bounds) {
  for (auto& observer : observers_) {
    observer.OnPositionRequiresUpdate();
  }
}

void ElectronWebModalDialogHelper::OnWidgetDestroying(views::Widget* widget) {
  widget_observation_.Reset();
}

views::Widget* ElectronWebModalDialogHelper::GetHostWidget() const {
  return views::Widget::GetTopLevelWidgetForNativeView(
      web_contents()->GetNativeView());
}

WEB_CONTENTS_USER_DATA_KEY_IMPL(ElectronWebModalDialogHelper);

}  // namespace electron
