<script setup>
import { api } from '../src/api'
import SendBox from '../src/components/SendBox.vue'

// Same request the mailbox sendbox tab makes in frontend/src/views/Index.vue.
const fetchSenboxData = async (limit, offset) => {
  return await api.fetch(`/api/sendbox?limit=${limit}&offset=${offset}`)
}
</script>

<template>
  <SendBox :fetchMailData="fetchSenboxData" />
</template>
