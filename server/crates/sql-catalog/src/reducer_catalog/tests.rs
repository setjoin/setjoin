use super::*;

const SCOPE: CatalogScope = CatalogScope {
    tenant_id: 17,
    owner_id: 23,
    generation: 41,
};

const MAILBOX: Parameter<'static> = Parameter {
    name: "p_mailbox_id",
    ty: Type::INT8,
    mode: ParameterMode::In,
};

const VARIADIC: Parameter<'static> = Parameter {
    name: "p_values",
    ty: Type::INT8_ARRAY,
    mode: ParameterMode::Variadic,
};

const INVOKER: Reducer<'static> = Reducer {
    scope: SCOPE,
    name: "account_scope",
    parameters: &[MAILBOX],
    security_definer: false,
    search_path: None,
};

const DEFINER: Reducer<'static> = Reducer {
    scope: SCOPE,
    name: "approval_active_delegate",
    parameters: &[Parameter {
        name: "p_user_id",
        ty: Type::INT8,
        mode: ParameterMode::In,
    }],
    security_definer: true,
    search_path: Some(&["pg_catalog", "public"]),
};

fn rejected_on_either_side(row: Reducer<'_>, reason: Violation) {
    assert_eq!(
        validate_reducer_catalog(SCOPE, &[row], &[INVOKER]),
        Err(CatalogError::Ownership { index: 0, reason })
    );
    assert_eq!(
        validate_reducer_catalog(SCOPE, &[INVOKER], &[row]),
        Err(CatalogError::Catalog { index: 0, reason })
    );
}

#[test]
fn requires_a_nonempty_bijection_even_when_counts_match() {
    assert_eq!(
        validate_reducer_catalog(SCOPE, &[], &[]),
        Err(CatalogError::EmptyCatalog)
    );
    for manifest in [&[][..], &[INVOKER][..]] {
        assert_eq!(
            validate_reducer_catalog(SCOPE, manifest, &[DEFINER]),
            Err(CatalogError::Catalog {
                index: 0,
                reason: Violation::MissingOwnership
            })
        );
    }
    assert_eq!(
        validate_reducer_catalog(SCOPE, &[INVOKER, DEFINER], &[INVOKER]),
        Err(CatalogError::Ownership {
            index: 1,
            reason: Violation::MissingReducer
        })
    );
    assert_eq!(
        validate_reducer_catalog(SCOPE, &[INVOKER], &[]),
        Err(CatalogError::Ownership {
            index: 0,
            reason: Violation::MissingReducer
        })
    );
}

#[test]
fn scope_must_be_positive_and_independently_authorized() {
    for value in [i64::MIN, -1, 0, 1, i64::MAX] {
        for scope in [
            CatalogScope {
                tenant_id: value,
                ..SCOPE
            },
            CatalogScope {
                owner_id: value,
                ..SCOPE
            },
            CatalogScope {
                generation: value,
                ..SCOPE
            },
        ] {
            let row = Reducer { scope, ..INVOKER };
            rejected_on_either_side(row, Violation::ScopeMismatch);
            let result = validate_reducer_catalog(scope, &[row], &[row]);
            if value <= 0 {
                assert_eq!(result, Err(CatalogError::InvalidScope));
            } else {
                assert_eq!(result, Ok(()));
            }
        }
    }
}

#[test]
fn ordered_input_types_distinguish_overloads_and_order_of_rows_is_irrelevant() {
    let label = Parameter {
        name: "p_label",
        ty: Type::TEXT,
        ..MAILBOX
    };
    let left = Reducer {
        parameters: &[MAILBOX, label.clone()],
        ..INVOKER
    };
    let right = Reducer {
        parameters: &[label, MAILBOX],
        ..INVOKER
    };
    let zero = Reducer {
        parameters: &[],
        ..INVOKER
    };
    assert_eq!(
        validate_reducer_catalog(
            SCOPE,
            &[left, zero, INVOKER, right, DEFINER],
            &[DEFINER, right, INVOKER, zero, left],
        ),
        Ok(())
    );
    assert_eq!(
        validate_reducer_catalog(SCOPE, &[left], &[right]),
        Err(CatalogError::Catalog {
            index: 0,
            reason: Violation::MissingOwnership
        })
    );
}

#[test]
fn names_modes_outputs_and_security_do_not_create_new_overloads() {
    let output = Parameter {
        name: "result",
        mode: ParameterMode::Out,
        ..MAILBOX
    };
    for duplicate in [
        INVOKER,
        Reducer {
            parameters: DEFINER.parameters,
            ..INVOKER
        },
        Reducer {
            parameters: &[MAILBOX, output],
            ..INVOKER
        },
        Reducer {
            parameters: &[Parameter {
                mode: ParameterMode::InOut,
                ..MAILBOX
            }],
            ..INVOKER
        },
        Reducer {
            name: INVOKER.name,
            ..DEFINER
        },
    ] {
        let rows = [INVOKER, duplicate];
        assert_eq!(
            validate_reducer_catalog(SCOPE, &rows, &[INVOKER]),
            Err(CatalogError::Ownership {
                index: 1,
                reason: Violation::DuplicateSignature
            })
        );
        assert_eq!(
            validate_reducer_catalog(SCOPE, &[INVOKER], &rows),
            Err(CatalogError::Catalog {
                index: 1,
                reason: Violation::DuplicateSignature
            })
        );
    }
}

#[test]
fn retired_parameter_is_rejected_in_any_position_mode_or_type() {
    for (name, mode, ty) in [
        ("p_account_id", ParameterMode::In, Type::INT8),
        ("P_ACCOUNT_ID", ParameterMode::Out, Type::TEXT),
        ("p_Account_Id", ParameterMode::InOut, Type::INT4),
        ("p_account_id", ParameterMode::Variadic, Type::INT8_ARRAY),
        ("p_account_id", ParameterMode::In, custom_type(16384)),
    ] {
        let row = Reducer {
            parameters: &[MAILBOX, Parameter { name, mode, ty }],
            ..INVOKER
        };
        rejected_on_either_side(row, Violation::RetiredAccountId);
    }
    let similar = Reducer {
        parameters: &[Parameter {
            name: "p_account_ids",
            ty: Type::INT8_ARRAY,
            ..MAILBOX
        }],
        ..INVOKER
    };
    assert_eq!(
        validate_reducer_catalog(SCOPE, &[similar], &[similar]),
        Ok(())
    );
}

#[test]
fn parameter_currency_and_modes_must_match_even_with_the_same_oids() {
    for parameters in [
        DEFINER.parameters,
        &[Parameter {
            mode: ParameterMode::InOut,
            ..MAILBOX
        }],
    ] {
        let row = Reducer {
            parameters,
            ..INVOKER
        };
        assert_eq!(
            validate_reducer_catalog(SCOPE, &[INVOKER], &[row]),
            Err(CatalogError::Catalog {
                index: 0,
                reason: Violation::ParameterMismatch
            })
        );
    }
    for name in ["p_mailbox_id", "p_user_id"] {
        let row = Reducer {
            parameters: &[Parameter {
                name,
                ty: Type::INT4,
                ..MAILBOX
            }],
            ..INVOKER
        };
        rejected_on_either_side(row, Violation::InvalidIdentityType);
    }
}

fn custom_type(oid: u32) -> Type {
    Type::new("custom".into(), oid, Kind::Simple, "public".into())
}

#[test]
fn custom_unknown_and_spoofed_builtin_types_are_rejected() {
    for oid in [0, Type::INT8.oid(), 16383, 16384, u32::MAX] {
        let row = Reducer {
            parameters: &[Parameter {
                ty: custom_type(oid),
                ..MAILBOX
            }],
            ..INVOKER
        };
        rejected_on_either_side(row, Violation::UnsupportedType);
    }
}

#[test]
fn identifiers_must_be_canonical_unique_and_fit_postgres_limits() {
    for name in [
        "",
        " ",
        "0x",
        "public.f",
        "F",
        "\"p_account_id\"",
        "a\0b",
        &"x".repeat(64),
    ] {
        rejected_on_either_side(Reducer { name, ..INVOKER }, Violation::InvalidIdentifier);
        let row = Reducer {
            parameters: &[Parameter { name, ..MAILBOX }],
            ..INVOKER
        };
        rejected_on_either_side(row, Violation::InvalidIdentifier);
    }
    let row = Reducer {
        parameters: &[MAILBOX, MAILBOX],
        ..INVOKER
    };
    rejected_on_either_side(row, Violation::DuplicateParameter);
    let row = Reducer {
        name: &"x".repeat(63),
        ..INVOKER
    };
    assert_eq!(validate_reducer_catalog(SCOPE, &[row], &[row]), Ok(()));
}

#[test]
fn variadic_rejects_scalars_even_when_both_sides_match() {
    for ty in [Type::INT8, Type::TEXT, Type::ANYELEMENT] {
        let row = Reducer {
            parameters: &[Parameter { ty, ..VARIADIC }],
            ..INVOKER
        };
        rejected_on_either_side(row, Violation::InvalidVariadic);
        assert_eq!(
            validate_reducer_catalog(SCOPE, &[row], &[row]),
            Err(CatalogError::Ownership {
                index: 0,
                reason: Violation::InvalidVariadic
            })
        );
    }
}

#[test]
fn only_outputs_may_follow_a_variadic_input() {
    const OUTPUT: Parameter<'static> = Parameter {
        name: "result",
        ty: Type::INT8,
        mode: ParameterMode::Out,
    };
    for ty in [
        Type::INT8_ARRAY,
        Type::ANY,
        Type::ANYARRAY,
        Type::ANYCOMPATIBLEARRAY,
    ] {
        let row = Reducer {
            parameters: &[MAILBOX, Parameter { ty, ..VARIADIC }, OUTPUT],
            ..INVOKER
        };
        assert_eq!(validate_reducer_catalog(SCOPE, &[row], &[row]), Ok(()));
    }
    for mode in [
        ParameterMode::In,
        ParameterMode::InOut,
        ParameterMode::Variadic,
    ] {
        let trailing = Parameter {
            name: "p_more",
            mode,
            ..VARIADIC
        };
        let row = Reducer {
            parameters: &[VARIADIC, OUTPUT, trailing],
            ..INVOKER
        };
        rejected_on_either_side(row, Violation::InvalidVariadic);
    }
}

#[test]
fn postgres_argument_limit_counts_only_inputs() {
    let names: Vec<_> = (0..101).map(|i| format!("p_{i}")).collect();
    let mut parameters: Vec<_> = names
        .iter()
        .map(|name| Parameter { name, ..MAILBOX })
        .collect();
    rejected_on_either_side(
        Reducer {
            parameters: &parameters,
            ..INVOKER
        },
        Violation::TooManyInputs,
    );
    parameters[100].mode = ParameterMode::Out;
    let row = Reducer {
        parameters: &parameters,
        ..INVOKER
    };
    assert_eq!(validate_reducer_catalog(SCOPE, &[row], &[row]), Ok(()));
}

#[test]
fn definers_require_an_explicit_function_local_path() {
    let paths: [Option<&[&str]>; 10] = [
        None,
        Some(&[]),
        Some(&[""]),
        Some(&[" "]),
        Some(&["$user", "public"]),
        Some(&["pg_temp", "pg_catalog"]),
        Some(&["public", "pg_catalog"]),
        Some(&["pg_catalog", "other"]),
        Some(&["pg_catalog", "public", "public"]),
        Some(&["pg_catalog, public"]),
    ];
    for search_path in paths {
        rejected_on_either_side(
            Reducer {
                search_path,
                ..DEFINER
            },
            Violation::InvalidSearchPath,
        );
    }
}

#[test]
fn even_an_explicit_path_and_privilege_mode_must_match_the_manifest() {
    let paths: [&[&str]; 5] = [
        &["pg_catalog"],
        &["public"],
        &["public", "pg_temp"],
        &["pg_catalog", "pg_temp"],
        &["pg_catalog", "public", "pg_temp"],
    ];
    for path in paths {
        let row = Reducer {
            search_path: Some(path),
            ..DEFINER
        };
        assert_eq!(validate_reducer_catalog(SCOPE, &[row], &[row]), Ok(()));
        assert_eq!(
            validate_reducer_catalog(SCOPE, &[DEFINER], &[row]),
            Err(CatalogError::Catalog {
                index: 0,
                reason: Violation::SecurityMismatch
            })
        );
    }
    let invoker = Reducer {
        security_definer: false,
        ..DEFINER
    };
    assert_eq!(
        validate_reducer_catalog(SCOPE, &[invoker], &[DEFINER]),
        Err(CatalogError::Catalog {
            index: 0,
            reason: Violation::SecurityMismatch
        })
    );
}

#[test]
fn debug_does_not_expose_scope_names_or_paths() {
    let debug = format!("{SCOPE:?} {MAILBOX:?} {DEFINER:#?}");
    for hidden in [
        "17",
        "23",
        "41",
        MAILBOX.name,
        DEFINER.name,
        "pg_catalog",
        "public",
    ] {
        assert!(!debug.contains(hidden));
    }
}
