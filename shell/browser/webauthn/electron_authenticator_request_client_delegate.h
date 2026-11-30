// Copyright (c) 2026 Anthropic, PBC.
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

#ifndef ELECTRON_SHELL_BROWSER_WEBAUTHN_ELECTRON_AUTHENTICATOR_REQUEST_CLIENT_DELEGATE_H_
#define ELECTRON_SHELL_BROWSER_WEBAUTHN_ELECTRON_AUTHENTICATOR_REQUEST_CLIENT_DELEGATE_H_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "base/dcheck_is_on.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_observation.h"
#include "build/build_config.h"
#include "content/public/browser/authenticator_request_client_delegate.h"
#include "content/public/browser/global_routing_id.h"
#include "device/fido/fido_discovery_base.h"
#include "device/fido/fido_request_handler_base.h"

namespace content {
class RenderFrameHost;
}

namespace gin {
class Arguments;
}

namespace electron {

class ElectronAuthenticatorDialogController;

class ElectronAuthenticatorRequestClientDelegate
    : public content::AuthenticatorRequestClientDelegate {
 public:
  explicit ElectronAuthenticatorRequestClientDelegate(
      content::RenderFrameHost* render_frame_host);
  ~ElectronAuthenticatorRequestClientDelegate() override;

  // Like Chrome's AuthenticatorRequestScheduler::CreateRequestDelegate(),
  // returns nullptr when the WebContents already has an active request, since
  // the built-in dialog is tab-modal. Only applies when the session enables
  // that dialog.
  static std::unique_ptr<ElectronAuthenticatorRequestClientDelegate> Create(
      content::RenderFrameHost* render_frame_host);

  // disable copy
  ElectronAuthenticatorRequestClientDelegate(
      const ElectronAuthenticatorRequestClientDelegate&) = delete;
  ElectronAuthenticatorRequestClientDelegate& operator=(
      const ElectronAuthenticatorRequestClientDelegate&) = delete;

#if DCHECK_IS_ON()
  // Makes every request see one virtual CTAP 2.1 security key whose built-in
  // user verification is locked and which has a PIN set, so that Chromium
  // falls back to asking for the PIN. DevTools' virtual authenticators cannot
  // be given a PIN; specs reach this through the testing binding instead.
  // |pin_retries| is the number of wrong PINs the key allows before it locks.
  static void SetSimulateUvLockedPinSecurityKeyForTesting(bool enabled,
                                                          int pin_retries);
  // Makes that key a USB key, found next to a platform authenticator that never
  // answers, like a security key plugged in while Touch ID waits.
  static void SetSimulateUsbKeyBesidePlatformAuthenticatorForTesting(
      bool enabled);
  // With |later|, the simulated key is found only on
  // PlugInSimulatedKeyForTesting(), after the request was enumerated.
  static void SetPlugInSimulatedKeyLaterForTesting(bool later);
  static void PlugInSimulatedKeyForTesting();
  // How many requests have been enumerated so far, in this process.
  static int GetTransportEnumerationCountForTesting();
  // While |defer| is true, a request's transport enumeration is held back
  // until ReleaseDeferredTransportEnumerationForTesting(), so that specs can
  // make a key ask for its PIN before the request's transports are known.
  static void SetDeferTransportEnumerationForTesting(bool defer);
  static void ReleaseDeferredTransportEnumerationForTesting();
#endif

  // content::AuthenticatorRequestClientDelegate:
  void SetRelyingPartyId(const std::string& rp_id) override;
  void SetUIPresentation(UIPresentation ui_presentation) override;
  bool DoesBlockRequestOnFailure(InterestingFailureReason reason) override;
  void StartObserving(device::FidoRequestHandlerBase* request_handler) override;
  void StopObserving(device::FidoRequestHandlerBase* request_handler) override;
  void RegisterActionCallbacks(
      base::OnceClosure cancel_callback,
      base::OnceClosure immediate_not_found_callback,
      base::RepeatingClosure start_over_callback,
      AccountPreselectedCallback account_preselected_callback,
      PasswordSelectedCallback password_selected_callback,
      device::FidoRequestHandlerBase::RequestCallback request_callback,
      base::OnceClosure cancel_ui_timeout_callback,
      base::RepeatingClosure bluetooth_adapter_power_on_callback,
      base::RepeatingCallback<
          void(device::FidoRequestHandlerBase::BlePermissionCallback)>
          request_ble_permission_callback) override;
  void SelectAccount(
      std::vector<device::AuthenticatorGetAssertionResponse> responses,
      base::OnceCallback<void(device::AuthenticatorGetAssertionResponse)>
          callback) override;
  bool EmbedderControlsAuthenticatorDispatch(
      const device::FidoAuthenticator& authenticator) override;
  void FidoAuthenticatorAdded(
      const device::FidoAuthenticator& authenticator) override;
  void OnTransportAvailabilityEnumerated(
      device::FidoRequestHandlerBase::TransportAvailabilityInfo data) override;
  bool SupportsPIN() const override;
  void CollectPIN(
      CollectPINOptions options,
      base::OnceCallback<void(std::u16string)> provide_pin_cb) override;
  void FinishCollectToken() override;
  std::vector<std::unique_ptr<device::FidoDiscoveryBase>>
  CreatePlatformDiscoveries() override;

 private:
  struct PendingAuthenticator {
    std::string id;
    std::string display_name;
  };

  void OnAccountSelected(gin::Arguments* args);
  void CancelPendingAccountSelection();
  void CancelRequest();
  void StartOver();
  void HandleTransportAvailability(
      device::FidoRequestHandlerBase::TransportAvailabilityInfo data);
  bool UsesBuiltInDialog() const;
  ElectronAuthenticatorDialogController* GetDialogController();
  void MaybeEmitSelectAuthenticatorEvent();
  void DispatchDefaultAuthenticator();
  void OnAuthenticatorSelected(gin::Arguments* args);

  const content::GlobalRenderFrameHostId render_frame_host_id_;
  // Whether the session showed Chromium's dialogs when the request started.
  // Read once, so that turning the setting on or off mid-request cannot leave
  // the request half in either mode.
  const bool use_built_in_dialog_;
  std::string relying_party_id_;
  UIPresentation ui_presentation_ = UIPresentation::kModal;
  base::OnceClosure cancel_callback_;
  base::RepeatingClosure start_over_callback_;
  device::FidoRequestHandlerBase::RequestCallback request_callback_;

  base::ScopedObservation<device::FidoRequestHandlerBase,
                          device::FidoRequestHandlerBase::Observer>
      request_handler_observation_{this};

  std::vector<device::AuthenticatorGetAssertionResponse> pending_responses_;
  base::OnceCallback<void(device::AuthenticatorGetAssertionResponse)>
      select_account_callback_;

  // Chrome's WebAuthn dialog for this request, when the session enables it.
  std::unique_ptr<ElectronAuthenticatorDialogController> dialog_controller_;

  std::vector<PendingAuthenticator> pending_authenticators_;
  bool controls_dispatch_ = false;
  bool has_platform_authenticator_ = false;
  bool has_usb_key_ = false;
#if DCHECK_IS_ON()
  std::optional<device::FidoRequestHandlerBase::TransportAvailabilityInfo>
      deferred_transport_availability_;
#endif

  base::WeakPtrFactory<ElectronAuthenticatorRequestClientDelegate>
      weak_factory_{this};
};

}  // namespace electron

#endif  // ELECTRON_SHELL_BROWSER_WEBAUTHN_ELECTRON_AUTHENTICATOR_REQUEST_CLIENT_DELEGATE_H_
