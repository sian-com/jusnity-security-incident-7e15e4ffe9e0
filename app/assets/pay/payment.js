// Demo payment application (teaching lab, fictional shop).
// It sends the card fields only to this shop's own /api/pay endpoint.
(function () {
  "use strict";
  var form = document.getElementById("pay-form");
  if (!form) {
    return;
  }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var data = {
      card_name: form.card_name.value,
      card_number: form.card_number.value,
      exp: form.exp.value,
      cvc: form.cvc.value,
      amount: Number(form.amount.value)
    };
    fetch("/api/pay", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data)
    })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        document.getElementById("pay-result").textContent =
          j.status === "approved" ? "決済を受け付けました（教材の模擬処理）" : "決済できませんでした";
      });
  });
})();
