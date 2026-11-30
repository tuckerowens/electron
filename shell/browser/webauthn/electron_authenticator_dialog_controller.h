// Copyright (c) 2026 Amazon.com, Inc.
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

#ifndef ELECTRON_SHELL_BROWSER_WEBAUTHN_ELECTRON_AUTHENTICATOR_DIALOG_CONTROLLER_H_
#define ELECTRON_SHELL_BROWSER_WEBAUTHN_ELECTRON_AUTHENTICATOR_DIALOG_CONTROLLER_H_

#include <optional>
#include <string>
#include <vector>

#include "base/dcheck_is_on.h"
#include "base/functional/callback.h"
#include "base/memory/scoped_refptr.h"
#include "chrome/browser/webauthn/authenticator_request_dialog_model.h"
#include "content/public/browser/global_routing_id.h"
#include "device/fido/fido_request_handler_base.h"

namespace electron {

// Drives Chrome's AuthenticatorRequestDialogModel through the steps of a USB
// security key request that asks for a PIN, in place of Chrome's
// AuthenticatorRequestDialogController, which depends on Profile, passkeys and
// the Google Password Manager. Each method that mirrors a Chrome method says
// which one, so that a Chromium roll can diff them.
class ElectronAuthenticatorDialogController
    : public AuthenticatorRequestDialogModel::Observer {
 public:
  using CollectPINOptions =
      device::FidoRequestHandlerBase::Observer::CollectPINOptions;

  // |cancel_callback| ends the request, which destroys this object's owner.
  // |start_over_callback| restarts it.
  ElectronAuthenticatorDialogController(
      scoped_refptr<AuthenticatorRequestDialogModel> model,
      content::GlobalRenderFrameHostId render_frame_host_id,
      base::RepeatingClosure cancel_callback,
      base::RepeatingClosure start_over_callback);
  ~ElectronAuthenticatorDialogController() override;

  using TransportAvailabilityInfo =
      device::FidoRequestHandlerBase::TransportAvailabilityInfo;

  void SetRelyingPartyId(const std::string& relying_party_id);
  void UpdateModelForTransportAvailability(
      const TransportAvailabilityInfo& tai);
  // |has_platform_authenticator| is whether a platform authenticator (Touch
  // ID, platform passkeys) was found for the request, and |has_usb_key|
  // whether a USB security key was.
  void StartFlow(const TransportAvailabilityInfo& tai,
                 bool has_platform_authenticator,
                 bool has_usb_key);
  // A USB security key appeared after StartFlow().
  void OnUsbKeyAdded();
  void CollectPIN(CollectPINOptions options,
                  base::OnceCallback<void(std::u16string)> provide_pin_cb);
  void FinishCollectToken();
  void OnRequestTimeout();
  void OnActivatedKeyNotRegistered();
  void OnActivatedKeyAlreadyRegistered();
  void OnSoftPINBlock();
  void OnHardPINBlock();
  void OnAuthenticatorRemovedDuringPINEntry();
  void OnAuthenticatorMissingResidentKeys();
  void OnAuthenticatorMissingUserVerification();
  void OnAuthenticatorMissingLargeBlob();
  void OnNoCommonAlgorithms();
  void OnAuthenticatorStorageFull();
  AuthenticatorRequestDialogModel* model() { return model_.get(); }
  bool started() const { return started_; }

  // AuthenticatorRequestDialogModel::Observer:
  void CancelAuthenticatorRequest() override;
  void OnRequestComplete() override;
  void OnHavePIN(std::u16string pin) override;
  void StartOver() override;
  void OnStepTransition() override;

#if DCHECK_IS_ON()
  // Test-only view of the dialog of the most recent request, so that specs can
  // see which step is showing and press its buttons.
  struct SheetForTesting {
    SheetForTesting();
    SheetForTesting(const SheetForTesting&);
    ~SheetForTesting();
    std::string step;
    std::u16string title;
    std::u16string description;
    std::vector<std::u16string> additional_descriptions;
    std::u16string error;
    // Empty when the sheet has no such button.
    std::u16string other_mechanism_button_label;
    std::u16string accept_button_label;
    std::u16string cancel_button_label;
  };
  struct StateForTesting {
    SheetForTesting sheet;
    bool dialog_active;
  };
  static std::optional<StateForTesting> GetStateForTesting();
  // Every step the most recent request went through, in order.
  static std::vector<std::string> GetStepHistoryForTesting();
  // The sheet of every dialog step of the most recent request, in order, read
  // when the step was entered. Steps can be too short-lived to read live.
  static std::vector<SheetForTesting> GetSheetHistoryForTesting();
  static void SubmitPinForTesting(std::u16string pin);
  // Whether the most recent request, if still open, has been enumerated, so
  // that its first step (if any) is no longer held back.
  static bool IsRequestStartedForTesting();
  // The step the most recent request holds until it is enumerated, or "".
  static std::string GetPendingStepForTesting();
  static void PressBackForTesting();
  // Presses the sheet's accept button, such as "Try again".
  static void AcceptForTesting();
  static void CancelForTesting();
#endif

 private:
  bool is_request_complete() const;
  void SetCurrentStep(AuthenticatorRequestDialogModel::Step step);

  scoped_refptr<AuthenticatorRequestDialogModel> model_;
  const content::GlobalRenderFrameHostId render_frame_host_id_;
  base::RepeatingClosure cancel_callback_;
  base::RepeatingClosure start_over_callback_;
  base::OnceCallback<void(std::u16string)> pin_callback_;
  // Whether StartFlow() has run. Until then steps are held in |pending_step_|,
  // so that no sheet shows before the model knows the request's type.
  bool started_ = false;
  std::optional<AuthenticatorRequestDialogModel::Step> pending_step_;
};

}  // namespace electron

#endif  // ELECTRON_SHELL_BROWSER_WEBAUTHN_ELECTRON_AUTHENTICATOR_DIALOG_CONTROLLER_H_
