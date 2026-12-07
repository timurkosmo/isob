// ИСОБ: блок «Анализ ИИ» - запуск заданий без перезагрузки страницы и ожидание ответа.
function aiPanel(dataId, statusUrl) {
  return {
    jobs: [], busy: {}, error: "", notice: "", now: Date.now(),

    init() {
      const el = document.getElementById(dataId);
      this.jobs = el ? JSON.parse(el.textContent) : [];
      this.jobs.filter(j => !j.done).forEach(j => this.poll(j.id));
      setInterval(() => { this.now = Date.now(); }, 1000);
    },

    elapsed(j) {
      const s = Math.max(0, Math.round((this.now - j.created_ts) / 1000));
      return s < 60 ? s + " с" : Math.floor(s / 60) + " мин " + (s % 60) + " с";
    },

    async json(r) {
      if (!(r.headers.get("Content-Type") || "").includes("application/json")) {
        throw new Error(r.status === 403 ? "Недостаточно прав"
          : "Сессия истекла или сервер недоступен, обновите страницу");
      }
      return r.json();
    },

    async run(form) {
      const key = form.getAttribute("action");
      if (this.busy[key]) return;
      this.busy[key] = true; this.error = ""; this.notice = "";
      try {
        const r = await fetch(key, { method: "POST", body: new FormData(form),
          headers: { "X-ISOB-Ajax": "1" }, credentials: "same-origin" });
        const d = await this.json(r);
        if (!d.ok) { this.error = d.error || "Не удалось запустить задание"; return; }
        if (d.notice) this.notice = d.notice;
        const i = this.jobs.findIndex(j => j.id === d.job.id);
        if (i === -1) this.jobs.unshift(d.job); else this.jobs[i] = d.job;
        if (!d.job.done) this.poll(d.job.id);
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy[key] = false;
      }
    },

    poll(id) {
      let tries = 0;
      const tick = async () => {
        tries += 1;
        try {
          const r = await fetch(statusUrl.replace("__ID__", id),
            { headers: { "X-ISOB-Ajax": "1" }, credentials: "same-origin" });
          const d = await this.json(r);
          const i = this.jobs.findIndex(j => j.id === id);
          if (i !== -1) this.jobs[i] = d;
          if (d.done) return;
        } catch (e) { /* временная ошибка сети, повторим */ }
        if (tries < 200) setTimeout(tick, tries < 10 ? 1500 : 3000);   // до ~10 минут
      };
      setTimeout(tick, 1000);
    },

    copy(j) {
      navigator.clipboard.writeText(j.text);
      j._copied = true; setTimeout(() => { j._copied = false; }, 1500);
    },
  };
}
