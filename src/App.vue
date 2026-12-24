<script setup lang="ts">
import { onMounted, ref } from "vue";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { confirm, message } from "@tauri-apps/plugin-dialog";
import { api, type LicenseStatus } from "./lib/api";
import { mayClose, type CloseQuestions, type OpenWork } from "./lib/unsaved";
import LicenseGate from "./components/LicenseGate.vue";
import PdfViewer from "./components/PdfViewer.vue";
import MarkdownEditor from "./components/MarkdownEditor.vue";

const status = ref<LicenseStatus | null>(null);
const docKind = ref<"pdf" | "markdown">("pdf");
const openPath = ref<string | undefined>(undefined);
const viewKey = ref(0);
const view = ref<{ openWork: OpenWork } | null>(null);

const SAVE = "Save";
const DISCARD = "Don't save";
const questions: CloseQuestions = {
  unsaved: async (name) => {
    const answer = await message(`Save your changes to ${name} before closing?`, {
      title: "PD-EZ",
      kind: "warning",
      buttons: { yes: SAVE, no: DISCARD, cancel: "Cancel" },
    });
    // Anything unexpected, such as closing the question itself, keeps the window open.
    return answer === SAVE ? "save" : answer === DISCARD ? "discard" : "cancel";
  },
  busy: () =>
    confirm("PD-EZ is still working on this document. Close anyway and lose unsaved changes?", {
      title: "PD-EZ",
      kind: "warning",
      okLabel: "Close anyway",
      cancelLabel: "Keep open",
    }),
  failed: async (why) => {
    await message(`PD-EZ stayed open because what you were typing could not be added:\n${why}`, {
      title: "PD-EZ",
      kind: "warning",
    });
  },
};

let asking = false;
function guardClose() {
  return getCurrentWindow().onCloseRequested(async (event) => {
    if (asking) {
      event.preventDefault();
      return;
    }
    if (!view.value) return;
    asking = true;
    try {
      if (!(await mayClose(view.value.openWork, questions))) event.preventDefault();
    } catch {
      event.preventDefault(); // could not ask: keep the work on screen
    } finally {
      asking = false;
    }
  });
}

function kindOf(path: string): "pdf" | "markdown" {
  return /\.(md|markdown)$/i.test(path) ? "markdown" : "pdf";
}

function onSwitchKind(path: string) {
  docKind.value = kindOf(path);
  openPath.value = path;
  viewKey.value++;
}

onMounted(async () => {
  void guardClose();
  status.value = await api.checkLicense();
  const launch = await api.getLaunchFile();
  if (launch) {
    docKind.value = kindOf(launch);
    openPath.value = launch;
  }
});
</script>

<template>
  <div class="app">
    <template v-if="status">
      <template v-if="status.licensed">
        <PdfViewer
          v-if="docKind === 'pdf'"
          ref="view"
          :key="'pdf-' + viewKey"
          :open-path="openPath"
          @switch-kind="onSwitchKind"
        />
        <MarkdownEditor
          v-else
          ref="view"
          :key="'md-' + viewKey"
          :open-path="openPath"
          @switch-kind="onSwitchKind"
        />
      </template>
      <LicenseGate v-else @activated="(s) => (status = s)" />
      <span v-if="status.licensed && status.dev_build && !status.email" class="devbadge">DEV</span>
    </template>
  </div>
</template>

<style scoped>
.app {
  height: 100%;
  position: relative;
}
.devbadge {
  position: absolute;
  top: 0.6rem;
  right: 0.75rem;
  font-family: var(--mono);
  font-size: 0.65rem;
  letter-spacing: 0.1em;
  color: var(--well);
  background: var(--accent);
  border-radius: 4px;
  padding: 0.1rem 0.4rem;
  pointer-events: none;
}
</style>
