"use strict";

const plan = byId("calculator");
if (plan) {
    // Visual estimate only. The server calculates with integer bytes.
    plan.addEventListener("input", () => {
        const f = new FormData(plan);
        const capacity = Number(f.get("total")) * (f.get("unit") === "TB" ? 1000 : 1);
        const units = {"%": capacity / 100, "GB": 1, "TB": 1000};
        const reserve = Number(f.get("reserve")) * units[f.get("reserve_unit")];
        const users = Number(f.get("users"));
        const amount = Math.floor(((capacity - reserve) * 100) / users + 1e-9) / 100;
        const valid = amount > 0 && Number.isInteger(users) && users > 0 && reserve >= 0;
        const format = n => valid && Number.isFinite(n) ?
            n.toLocaleString("en-US", {minimumFractionDigits: 2, maximumFractionDigits: 2}) + " GB" : "—";
        byId("per-user").value = format(amount);
        byId("reserved").textContent = format(reserve);
        byId("allocated").textContent = format(amount * users);
        byId("unused").textContent = format(capacity - amount * users);
    });
}
