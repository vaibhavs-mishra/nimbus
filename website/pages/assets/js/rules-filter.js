// Filters the generated rule table. Rows are matched on textContent and toggled with the `hidden` attribute.
(function () {
  "use strict";
  var input = document.getElementById("rules-filter");
  var status = document.getElementById("rules-filter-status");
  var table = document.querySelector(".prose table");
  if (!input || !table) { return; }
  var rows = Array.prototype.slice.call(table.querySelectorAll("tbody tr"));
  var haystacks = rows.map(function (row) { return row.textContent.toLowerCase(); });

  function apply() {
    var query = input.value.trim().toLowerCase();
    var shown = 0;
    rows.forEach(function (row, i) {
      var match = query === "" || haystacks[i].indexOf(query) !== -1;
      row.hidden = !match;
      if (match) { shown += 1; }
    });
    status.textContent = query === "" ? "" : "Showing " + shown + " of " + rows.length + " rules";
  }

  input.addEventListener("input", apply);
  apply();
}());
