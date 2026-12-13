#!/usr/bin/env python3
"""Bounded USB experiment: refusal and restoration under transport failures."""
import unittest

import check_sie_wake_option as probe


class Device:
    def __init__(self, *, mapping=True, enabled=False, fault=None):
        self.option = 0x50
        self.original = self.option
        self.mapping = mapping
        self.enabled = enabled
        self.fault = fault
        self.calls = []
        self.shadow = bytes.fromhex('84170800')

    def ctrl_transfer(self, kind, request, value, index, data, **kwargs):
        self.calls.append((kind, request, value, index, data))
        assert index == 0 and kwargs == {'timeout': 500}
        if (kind, request, value) == (0x80, 6, 0x200):
            assert data == 32
            config = bytearray(probe.CONFIG)
            if self.mapping and self.option & 2:
                config[7] |= 0x20
            return config
        if (kind, request, value) == (0xc0, 5, 0xfe60):
            assert data == 4
            return self.shadow
        if (kind, request, value) == (0xc0, 5, 0xfe64):
            assert data == 1
            return bytes((self.option,))
        if (kind, request, value) == (0x40, 5, 0xfe64):
            assert data in (bytes((self.original,)), bytes((self.original | 2,)))
            self.option = data[0]
            if self.fault == 'candidate_write' and self.option & 2:
                self.fault = None
                raise TimeoutError('Write applied but acknowledgement lost')
            return 1
        if (kind, request, value) == (0x80, 0, 0):
            assert data == 2
            if self.fault == 'status_after_set' and self.enabled:
                self.fault = None
                raise TimeoutError('Status after set failed')
            return bytes((2 if self.enabled else 0, 0))
        if kind == 0 and request in (1, 3) and value == 1:
            assert data == b'' and self.mapping and self.option & 2
            self.enabled = request == 3
            return 0
        raise AssertionError('Unreviewed USB transfer')

    def outs(self):
        return [call for call in self.calls if not call[0] & 0x80]


class Tests(unittest.TestCase):
    def test_snapshot_has_no_writes(self):
        dev = Device()
        result = {}
        probe.inspect(dev, result)
        self.assertEqual(dev.outs(), [])
        self.assertEqual(result['result'], 'read_only_option_snapshot_complete')

    def test_wrong_shadow_or_preexisting_bit_refuses_all_writes(self):
        for cause in ('shadow', 'bit'):
            with self.subTest(cause=cause):
                dev = Device(mapping=False)
                if cause == 'shadow':
                    dev.shadow = bytes.fromhex('da0b11b7')
                else:
                    dev.option |= 2
                    dev.original = dev.option
                with self.assertRaises(RuntimeError):
                    probe.inspect(dev, {}, True)
                self.assertEqual(dev.outs(), [])

    def test_mapping_and_feature_verified_and_original_states_restored(self):
        for initially_enabled in (False, True):
            with self.subTest(initially_enabled=initially_enabled):
                dev = Device(enabled=initially_enabled)
                result = {}
                probe.inspect(dev, result, True)
                self.assertEqual(result['result'], 'mapping_and_feature_verified_volatile_only')
                self.assertTrue(result['wake_feature_restored'])
                self.assertTrue(result['option_and_configuration_restored'])
                self.assertEqual(dev.option, dev.original)
                self.assertEqual(dev.enabled, initially_enabled)

    def test_no_descriptor_effect_restores_option_without_feature_commands(self):
        dev = Device(mapping=False)
        result = {}
        probe.inspect(dev, result, True)
        self.assertFalse(result['only_remote_wake_attribute_changed'])
        self.assertTrue(result['option_and_configuration_restored'])
        self.assertEqual([call[:3] for call in dev.outs()],
                         [(0x40, 5, 0xfe64), (0x40, 5, 0xfe64)])

    def test_lost_write_acknowledgement_still_restores_option(self):
        dev = Device(fault='candidate_write')
        result = {}
        with self.assertRaises(TimeoutError):
            probe.inspect(dev, result, True)
        self.assertTrue(result['option_and_configuration_restored'])
        self.assertEqual(dev.option, dev.original)

    def test_failed_status_after_set_clears_feature_and_restores_option(self):
        dev = Device(fault='status_after_set')
        result = {}
        with self.assertRaises(TimeoutError):
            probe.inspect(dev, result, True)
        self.assertTrue(result['wake_feature_restored'])
        self.assertTrue(result['option_and_configuration_restored'])
        self.assertFalse(dev.enabled)
        self.assertEqual(dev.option, dev.original)


if __name__ == '__main__':
    unittest.main()
