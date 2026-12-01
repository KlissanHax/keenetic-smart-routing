import os
from unittest import TestCase
from unittest.mock import patch

from emergency_stop import request_from_log


class EmergencyStopTests(TestCase):
    def test_only_verified_unchanged_instance_gets_request(self):
        event = {'pid': 123, 'identity': {'boot_id': 'a' * 32, 'start_ticks': 42}, 'control_token': 'b' * 32}
        with patch('emergency_stop.read_recent_events', return_value=[]), \
             patch('emergency_stop.latest_lifecycle', return_value=event), \
             patch('emergency_stop.eligible_instance', return_value=True), \
             patch('emergency_stop.open_control_dir', side_effect=lambda _: os.open(os.devnull, os.O_RDONLY)), \
             patch('emergency_stop.request_stop') as stop:
            request_from_log('log', 'control')
            self.assertEqual(stop.call_args.args[1], 'b' * 32)

    def test_changed_instance_never_receives_request(self):
        first = {'pid': 123, 'identity': {'boot_id': 'a' * 32, 'start_ticks': 42}, 'control_token': 'b' * 32}
        second = dict(first, control_token='c' * 32)
        with patch('emergency_stop.read_recent_events', return_value=[]), \
             patch('emergency_stop.latest_lifecycle', side_effect=[first, second]), \
             patch('emergency_stop.eligible_instance', return_value=True), \
             patch('emergency_stop.open_control_dir', side_effect=lambda _: os.open(os.devnull, os.O_RDONLY)), \
             patch('emergency_stop.request_stop') as stop:
            with self.assertRaises(ValueError):
                request_from_log('log', 'control')
            stop.assert_not_called()
