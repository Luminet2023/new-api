/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'

import { SettingsPageProvider } from '../../components/settings-page-context'
import { ClaudeSettingsCard } from '../claude-settings-card'

const mutateAsync = vi.fn()

vi.mock('../../api', () => ({
  getUpstreamChannels: vi.fn(async () => ({
    success: true,
    message: '',
    data: [],
  })),
}))

vi.mock('../../hooks/use-update-option', () => ({
  useUpdateOption: () => ({ mutateAsync, isPending: false }),
}))

const defaultValues = {
  claude: {
    model_headers_settings: '{}',
    default_max_tokens: '{"default":8192}',
    thinking_adapter_enabled: true,
    thinking_adapter_budget_tokens_percentage: 0.8,
    safeguards_classifier_enabled: false,
    safeguards_classifier_channel_id: 0,
    safeguards_classifier_model: '',
    safeguards_classifier_timeout_ms: 15000,
  },
}

let actionsContainer: HTMLDivElement

function renderCard(overrides: Partial<typeof defaultValues.claude> = {}) {
  actionsContainer = document.createElement('div')
  document.body.appendChild(actionsContainer)
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  render(
    <QueryClientProvider client={queryClient}>
      <SettingsPageProvider actionsContainer={actionsContainer}>
        <ClaudeSettingsCard
          defaultValues={{
            claude: { ...defaultValues.claude, ...overrides },
          }}
        />
      </SettingsPageProvider>
    </QueryClientProvider>
  )
}

function saveButton() {
  return within(actionsContainer).getByRole('button', {
    name: 'Save Changes',
  })
}

describe('claude auto mode classifier settings', () => {
  beforeEach(() => {
    mutateAsync.mockReset()
  })

  afterEach(() => {
    actionsContainer?.remove()
  })

  test('saves only the key whose switch was changed', async () => {
    renderCard()

    fireEvent.click(
      screen.getByRole('switch', { name: 'Auto Mode Server Review' })
    )
    fireEvent.click(saveButton())

    await waitFor(() => expect(mutateAsync).toHaveBeenCalledTimes(1))
    expect(mutateAsync).toHaveBeenCalledWith({
      key: 'claude.safeguards_classifier_enabled',
      value: true,
    })
  })

  test('saves the classifier model input', async () => {
    renderCard()

    fireEvent.change(screen.getByLabelText('Classifier Model'), {
      target: { value: 'gpt-4.1-mini' },
    })
    fireEvent.click(saveButton())

    await waitFor(() => expect(mutateAsync).toHaveBeenCalledTimes(1))
    expect(mutateAsync).toHaveBeenCalledWith({
      key: 'claude.safeguards_classifier_model',
      value: 'gpt-4.1-mini',
    })
  })

  test('rejects a classifier timeout below one second', async () => {
    renderCard()

    fireEvent.change(screen.getByLabelText('Classifier Timeout (ms)'), {
      target: { value: '500' },
    })
    fireEvent.click(saveButton())

    expect(await screen.findByText('Must be at least 1000')).toBeInTheDocument()
    expect(mutateAsync).not.toHaveBeenCalled()
  })

  test('reports the review as ready only when a channel and model are set', () => {
    renderCard({
      safeguards_classifier_enabled: true,
      safeguards_classifier_channel_id: 3,
      safeguards_classifier_model: 'claude-haiku-4-5',
    })

    expect(screen.getByText('Ready')).toBeInTheDocument()
  })

  test('switches the review badge to ready once a model is entered', () => {
    renderCard({
      safeguards_classifier_enabled: true,
      safeguards_classifier_channel_id: 3,
      safeguards_classifier_model: '',
    })

    expect(screen.getByText('Not configured')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Classifier Model'), {
      target: { value: 'gpt-4.1-mini' },
    })

    expect(screen.getByText('Ready')).toBeInTheDocument()
  })
})
