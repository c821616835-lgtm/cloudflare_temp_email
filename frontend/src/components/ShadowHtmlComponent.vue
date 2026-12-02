<template>
    <div v-if="useFallback" ref="fallbackHost"></div>
    <div v-else ref="shadowHost"></div>
</template>

<script setup>
import { ref, watch, onMounted, onBeforeUnmount, nextTick } from 'vue';
import { sanitizeMailHtmlToFragment } from '../utils/sanitize-html';

const props = defineProps({
    htmlContent: {
        type: String,
        required: true,
    },
});

const shadowHost = ref(null);
const fallbackHost = ref(null);
let shadowRoot = null;
const useFallback = ref(false);

const replaceContent = (target) => {
    target.replaceChildren(sanitizeMailHtmlToFragment(props.htmlContent));
};

const renderFallback = async () => {
    useFallback.value = true;
    await nextTick();
    if (fallbackHost.value) {
        replaceContent(fallbackHost.value);
    }
};

/**
 * Renders sanitized content into Shadow DOM with fallback to a plain container
 */
const renderShadowDom = () => {
    if (useFallback.value) {
        renderFallback();
        return;
    }
    if (!shadowHost.value) return;

    try {
        // Initialize Shadow DOM if not already created
        if (!shadowRoot && shadowHost.value) {
            try {
                shadowRoot = shadowHost.value.attachShadow({ mode: 'open' });
            } catch (error) {
                console.warn('Shadow DOM not supported, falling back to plain container:', error);
                renderFallback();
                return;
            }
        }

        // Update content if Shadow DOM exists
        if (shadowRoot) {
            replaceContent(shadowRoot);
        }
    } catch (error) {
        console.error('Failed to render Shadow DOM, falling back to plain container:', error);
        renderFallback();
    }
};

// Initial render when component is mounted
onMounted(() => {
    // Check if Shadow DOM is supported in this browser
    if (typeof Element.prototype.attachShadow !== 'function') {
        console.warn('Shadow DOM is not supported in this browser, using plain container fallback');
        renderFallback();
        return;
    }

    renderShadowDom();
});

// Clean up resources when component is unmounted
onBeforeUnmount(() => {
    if (shadowRoot) {
        shadowRoot.replaceChildren();
    }
    shadowRoot = null;
});

// Update Shadow DOM when htmlContent changes
watch(() => props.htmlContent, () => {
    renderShadowDom();
}, { flush: 'post' });
</script>
