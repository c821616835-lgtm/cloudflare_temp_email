<script setup>
import { NConfigProvider, NMessageProvider } from 'naive-ui';
import MailBox from '../../src/components/MailBox.vue';
import SendMail from '../../src/views/index/SendMail.vue';
import { useGlobalState } from '../../src/store';
import { rawForCase } from './mail.js';

const { settings, indexTab } = useGlobalState();
settings.value.address = 'victim@example.test';
settings.value.send_balance = 1;

const raw = rawForCase(window.__mailCase);

const fetchMailData = async () => ({
    results: [{
        id: '1',
        source: 'attacker@example.test',
        raw,
        created_at: '2026-01-01T00:00:00Z',
        address: 'victim@example.test',
    }],
    count: 1,
});
</script>

<template>
    <!-- Same tab relationship as Index.vue: Reply sets indexTab to sendmail,
         and n-tab-pane's default display directive mounts SendMail only then. -->
    <n-config-provider>
        <n-message-provider>
            <n-tabs v-if="settings.address" type="card" v-model:value="indexTab">
                <n-tab-pane name="mailbox" tab="mailbox">
                    <MailBox :show-e-mail-to="false" :show-reply="true" :fetch-mail-data="fetchMailData" />
                </n-tab-pane>
                <n-tab-pane name="sendmail" tab="sendmail">
                    <SendMail />
                </n-tab-pane>
            </n-tabs>
        </n-message-provider>
    </n-config-provider>
</template>
