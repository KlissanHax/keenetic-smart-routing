import unittest
from unittest.mock import Mock, patch

from binding_helper import PROTOCOL, send_bound_socket


class BindingHelperTests(unittest.TestCase):
    def test_denies_nonmatching_uid_before_reading_any_request(self):
        connection = Mock()
        with patch('binding_helper.peer_uid', return_value=20001), \
                patch('binding_helper.socket.socket', side_effect=AssertionError):
            self.assertFalse(send_bound_socket(connection, 10001, {b'wan', b'vpn'}))
        connection.recv.assert_not_called()
        connection.sendmsg.assert_not_called()

    def test_denies_unknown_interface_without_creating_socket(self):
        connection = Mock()
        connection.recv.return_value = PROTOCOL + b'vpn\x00lo'
        with patch('binding_helper.peer_uid', return_value=10001), \
                patch('binding_helper.socket.socket', side_effect=AssertionError):
            self.assertFalse(send_bound_socket(connection, 10001, {b'wan', b'vpn'}))
        connection.sendmsg.assert_not_called()
