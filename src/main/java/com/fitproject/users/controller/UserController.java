package com.fitproject.users.controller;

import com.fitproject.users.dto.*;
import com.fitproject.users.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * Controller REST para la gestión de usuarios en MS-Users.
 *
 * <p>Expone operaciones CRUD sobre {@link com.fitproject.users.model.User} y el
 * endpoint de autenticación. Los BFFs y el Api-Gateway consumen este microservicio
 * para autenticar usuarios y obtener información de perfil.</p>
 *
 * <p>Base URL: {@code /api/v1/users}</p>
 *
 * @see UserService
 */
@RestController
@RequestMapping("/api/v1/users")
@RequiredArgsConstructor
@CrossOrigin(origins = "*")
public class UserController {

    private final UserService userService;

    /**
     * Autentica un usuario y retorna sus datos de perfil.
     * El token JWT es generado por el BFF, no por este microservicio.
     *
     * @param request DTO con {@code email} y {@code password}
     * @return 200 con datos del usuario autenticado
     * @throws IllegalArgumentException si las credenciales son inválidas
     */
    @PostMapping("/authenticate")
    public ResponseEntity<AuthResponse> authenticate(@Valid @RequestBody AuthRequest request) {
        return ResponseEntity.ok(userService.authenticate(request.getEmail(), request.getPassword()));
    }

    /**
     * Valida la contraseña de un usuario sin emitir token (usado por BFFs para operaciones críticas).
     *
     * @param body mapa con claves {@code email} y {@code password}
     * @return 200 si la contraseña es válida, 4xx si no lo es
     */
    @PostMapping("/validate-password")
    public ResponseEntity<Void> validatePassword(@RequestBody java.util.Map<String, String> body) {
        userService.validatePassword(body.get("email"), body.get("password"));
        return ResponseEntity.ok().build();
    }

    /**
     * Retorna todos los usuarios del sistema.
     *
     * @return 200 con lista de usuarios como DTOs
     */
    @GetMapping
    public ResponseEntity<List<UserDTO>> getAllUsers() {
        return ResponseEntity.ok(userService.getAllUsers());
    }

    /**
     * Retorna todos los usuarios con rol {@code TRABAJADOR}.
     *
     * @return 200 con lista de trabajadores disponibles para asignación de tareas
     */
    @GetMapping("/workers")
    public ResponseEntity<List<UserDTO>> getWorkers() {
        return ResponseEntity.ok(userService.getWorkers());
    }

    /**
     * Obtiene un usuario por su identificador UUID.
     *
     * @param userId identificador UUID del usuario
     * @return 200 con el DTO del usuario encontrado
     * @throws IllegalArgumentException si el usuario no existe
     */
    @GetMapping("/{userId}")
    public ResponseEntity<UserDTO> getUserById(@PathVariable String userId) {
        return ResponseEntity.ok(userService.getUserById(userId));
    }

    /**
     * Crea un nuevo usuario. La contraseña se hashea automáticamente con BCrypt.
     *
     * @param request datos del nuevo usuario validados por {@code @Valid}
     * @return 201 Created con el DTO del usuario persistido
     * @throws IllegalArgumentException si el email ya está registrado
     */
    @PostMapping
    public ResponseEntity<UserDTO> createUser(@Valid @RequestBody CreateUserRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(userService.createUser(request));
    }

    /**
     * Actualiza el rol de un usuario existente.
     *
     * @param userId identificador UUID del usuario
     * @param role   nuevo rol (e.g. {@code ADMIN}, {@code TRABAJADOR}, {@code SUPERVISOR_OBRA})
     * @return 200 con el DTO del usuario actualizado
     */
    @PatchMapping("/{userId}/role")
    public ResponseEntity<UserDTO> updateRole(
            @PathVariable String userId,
            @RequestParam String role) {
        return ResponseEntity.ok(userService.updateUserRole(userId, role));
    }

    /**
     * Alterna el estado activo/inactivo de un usuario (soft enable/disable).
     * Los usuarios inactivos no pueden autenticarse en el sistema.
     *
     * @param userId identificador UUID del usuario
     * @return 200 con el DTO del usuario con el nuevo estado {@code active}
     */
    @PatchMapping("/{userId}/toggle")
    public ResponseEntity<UserDTO> toggleActive(@PathVariable String userId) {
        return ResponseEntity.ok(userService.toggleUserActive(userId));
    }
}
