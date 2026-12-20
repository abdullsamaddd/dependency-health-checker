(function () {
  "use strict";

  var EXAMPLES = {
    npm: JSON.stringify({
      name: "example-app",
      dependencies: { express: "^4.18.2", request: "^2.88.2", lodash: "4.17.15", "left-pad": "1.3.0" },
      devDependencies: { jest: "^29.0.0" }
    }, null, 2),
    pip: "requests==2.31.0\nflask>=2.0\npyyaml==5.3\nnose\ndjango-rest-framework\n"
  };

  // Loading state on the Analyze button.
  var form = document.getElementById("analyze-form");
  var btn = document.getElementById("analyze-btn");
  if (form && btn) {
    form.addEventListener("submit", function () {
      btn.disabled = true;
      btn.textContent = "Checking registries...";
      btn.classList.add("is-loading");
    });
  }

  // "Try an example" buttons.
  var text = document.getElementById("manifest-text");
  document.querySelectorAll("[data-example]").forEach(function (el) {
    el.addEventListener("click", function () {
      if (text) { text.value = EXAMPLES[el.getAttribute("data-example")]; text.focus(); }
    });
  });

  // Report page: filter by name and by status.
  var input = document.getElementById("dep-filter");
  var chips = document.querySelectorAll(".chip");
  var rows = document.querySelectorAll(".dep-wrap");
  var empty = document.getElementById("no-match");
  var status = "all";

  function apply() {
    var q = input ? input.value.trim().toLowerCase() : "";
    var shown = 0;
    rows.forEach(function (row) {
      var ok = (status === "all" || row.dataset.status === status) && row.dataset.name.indexOf(q) !== -1;
      row.hidden = !ok;
      if (ok) shown++;
    });
    if (empty) empty.hidden = shown !== 0;
  }
  if (input) input.addEventListener("input", apply);
  chips.forEach(function (chip) {
    chip.addEventListener("click", function () {
      chips.forEach(function (c) { c.classList.remove("is-active"); });
      chip.classList.add("is-active");
      status = chip.dataset.status;
      apply();
    });
  });
})();
